//! Offers waiting for an answer, and the one in the popup.

use std::collections::VecDeque;

use vpn_ipc::Offer;

#[derive(Default)]
pub struct Offers {
    waiting: VecDeque<Offer>,
    shown: Option<Offer>,
}

impl Offers {
    /// Adds an offer or refreshes a known one: the service repeats open offers
    /// and sends them again when the game's programs change.
    pub fn update(&mut self, offer: Offer) {
        match self
            .shown
            .iter_mut()
            .chain(&mut self.waiting)
            .find(|o| o.id == offer.id)
        {
            Some(known) => *known = offer,
            None => self.waiting.push_back(offer),
        }
    }

    /// The next offer for the popup, unless there is one in it already or this
    /// is a bad moment, such as a full-screen game.
    pub fn next(&mut self, is_bad_moment: impl FnOnce() -> bool) -> Option<Offer> {
        if self.shown.is_some() || self.waiting.is_empty() || is_bad_moment() {
            return None;
        }
        self.shown = self.waiting.pop_front();
        self.shown.clone()
    }

    pub fn shown(&self) -> Option<&Offer> {
        self.shown.as_ref()
    }

    pub fn take_shown(&mut self) -> Option<Offer> {
        self.shown.take()
    }

    /// Forgets an offer. Returns whether the popup has to go.
    pub fn close(&mut self, id: u64) -> bool {
        self.waiting.retain(|o| o.id != id);
        self.shown.take_if(|o| o.id == id).is_some()
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(id: u64, pids: &[u32]) -> Offer {
        Offer {
            id,
            name: "Race".into(),
            path: r"d:\race\start.exe".into(),
            pids: pids.to_vec(),
        }
    }

    #[test]
    fn an_offer_from_a_full_screen_game_is_shown_after_it() {
        let mut offers = Offers::default();
        offers.update(offer(1, &[5]));
        assert_eq!(offers.next(|| true), None);
        // The game exits, and only then can the popup appear.
        offers.update(offer(1, &[]));
        assert_eq!(offers.next(|| false), Some(offer(1, &[])));
    }

    #[test]
    fn a_repeated_offer_only_refreshes_the_popup() {
        let mut offers = Offers::default();
        offers.update(offer(1, &[5]));
        offers.next(|| false);
        offers.update(offer(1, &[6]));
        assert_eq!(offers.shown(), Some(&offer(1, &[6])), "the game to close");
        offers.take_shown();
        assert_eq!(offers.next(|| false), None, "not queued a second time");
    }

    #[test]
    fn a_closed_offer_makes_room_for_the_next_one() {
        let mut offers = Offers::default();
        for id in 1..=3 {
            offers.update(offer(id, &[5]));
        }
        assert_eq!(offers.next(|| false).unwrap().id, 1);
        assert_eq!(offers.next(|| false), None, "one popup at a time");
        assert!(!offers.close(2), "it was only waiting");
        assert!(offers.close(1));
        assert_eq!(offers.next(|| false).unwrap().id, 3);
    }
}
