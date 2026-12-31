//! Decides when the user must hear about the VPN without looking at it.

use std::time::{Duration, Instant};

use crate::Phase;

/// Wi-Fi often drops for a moment, which is not worth a message.
const OUTAGE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alert {
    /// There was protection, and now traffic goes without the VPN.
    Exposed,
    /// The server is out of reach and traffic is blocked.
    Blocked,
    /// The VPN did not turn on.
    Failed,
    /// It works again after one of the above.
    Restored,
}

#[derive(Default)]
pub struct Alerts {
    /// The VPN worked and nobody has turned it off since.
    protected: bool,
    outage: Option<Instant>,
    told: Option<Alert>,
}

impl Alerts {
    /// Called on every change and once a second. Reports each problem once,
    /// however many attempts to reconnect follow.
    pub fn update(&mut self, phase: Phase, now: Instant) -> Option<Alert> {
        if phase != Phase::Reconnecting {
            self.outage = None;
        }
        let alert = match phase {
            Phase::On => {
                self.protected = true;
                return self.told.take().map(|_| Alert::Restored);
            }
            Phase::Reconnecting => {
                self.protected = true;
                let since = *self.outage.get_or_insert(now);
                if now.duration_since(since) < OUTAGE {
                    return None;
                }
                Alert::Blocked
            }
            // Only the user turns a working VPN off, and gets another phase.
            Phase::Connecting | Phase::Error | Phase::NoService | Phase::Starting
                if self.protected =>
            {
                Alert::Exposed
            }
            Phase::Error => Alert::Failed,
            Phase::Connecting | Phase::NoService | Phase::Starting => return None,
            _ => {
                self.forget();
                return None;
            }
        };
        (self.told.replace(alert) != Some(alert)).then_some(alert)
    }

    /// The user has stepped in, so what happens next is a new story.
    pub fn forget(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds phases one second apart.
    fn run(alerts: &mut Alerts, phases: &[Phase]) -> Vec<Alert> {
        let start = Instant::now();
        let second = |i| start + Duration::from_secs(i);
        (0..)
            .zip(phases)
            .filter_map(|(i, p)| alerts.update(*p, second(i)))
            .collect()
    }

    #[test]
    fn turning_the_vpn_on_and_off_is_no_news() {
        use Phase::*;
        let phases = [
            NoService,
            Starting,
            Off,
            Connecting,
            On,
            On,
            Waiting,
            Off,
            Connecting,
            On,
            Disconnecting,
            Off,
            NoService,
        ];
        assert_eq!(run(&mut Alerts::default(), &phases), []);
    }

    #[test]
    fn lost_protection_is_reported_once_and_so_is_its_return() {
        use Phase::*;
        let phases = [On, Connecting, Error, Connecting, Error, Connecting, On, On];
        let expected = [Alert::Exposed, Alert::Restored];
        assert_eq!(run(&mut Alerts::default(), &phases), expected);
        // The service has crashed.
        let expected = [Alert::Exposed];
        assert_eq!(run(&mut Alerts::default(), &[On, NoService]), expected);
    }

    #[test]
    fn only_a_long_outage_is_reported() {
        use Phase::*;
        let short = [On, Reconnecting, Reconnecting, On];
        assert_eq!(run(&mut Alerts::default(), &short), []);
        let mut long = vec![On];
        long.extend([Reconnecting; 9]);
        assert_eq!(run(&mut Alerts::default(), &long), [Alert::Blocked]);
        // Blocked traffic becoming open is a different problem.
        long.extend([Error, On]);
        let expected = [Alert::Blocked, Alert::Exposed, Alert::Restored];
        assert_eq!(run(&mut Alerts::default(), &long), expected);
    }

    #[test]
    fn a_failed_start_is_reported_for_every_attempt_of_the_user() {
        use Phase::*;
        let mut alerts = Alerts::default();
        // The service itself tries again and again.
        let phases = [Off, Connecting, Error, Connecting, Error];
        assert_eq!(run(&mut alerts, &phases), [Alert::Failed]);
        alerts.forget();
        assert_eq!(run(&mut alerts, &[Connecting, Error]), [Alert::Failed]);
    }
}
