//! Drives the service over its pipe, the way the interface does.

use std::error::Error;
use std::time::Duration;

use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio::time::{Instant, timeout_at};
use vpn_ipc::{
    AppState, ClientMsg, Connection, DisconnectMode, PROTOCOL_VERSION, ServerMsg, frame, pipe,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const HELP: &str = "\
lab-ctl state
lab-ctl import FILE.conf
lab-ctl exclude EXE
lab-ctl include EXE
lab-ctl connect
lab-ctl disconnect now|after
lab-ctl wait STATE SECONDS     disconnected, connected, reconnecting, games, error";

struct Client {
    rx: ReadHalf<NamedPipeClient>,
    tx: WriteHalf<NamedPipeClient>,
    state: AppState,
}

impl Client {
    async fn open() -> Result<Self> {
        let (rx, tx) = tokio::io::split(pipe::connect()?);
        let mut c = Self {
            rx,
            tx,
            state: AppState::default(),
        };
        let version = PROTOCOL_VERSION;
        c.send(ClientMsg::Hello { version }).await?;
        let limit = Instant::now() + Duration::from_secs(5);
        while !matches!(c.next(limit).await?, ServerMsg::State(_)) {}
        Ok(c)
    }

    async fn send(&mut self, msg: ClientMsg) -> Result<()> {
        Ok(frame::write(&mut self.tx, &msg).await?)
    }

    async fn next(&mut self, limit: Instant) -> Result<ServerMsg> {
        let msg = timeout_at(limit, frame::read::<ServerMsg>(&mut self.rx)).await??;
        if let ServerMsg::State(s) = &msg {
            self.state = (**s).clone();
        }
        Ok(msg)
    }

    /// Waits until `done` holds, or for the service to report an error.
    async fn until(&mut self, seconds: u64, done: impl Fn(&AppState) -> bool) -> Result<()> {
        let limit = Instant::now() + Duration::from_secs(seconds);
        while !done(&self.state) {
            match self.next(limit).await {
                Ok(ServerMsg::Error { text }) => return Err(text.into()),
                Ok(_) => {}
                Err(e) if Instant::now() >= limit => {
                    return Err(format!("still {} ({e})", name(&self.state)).into());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn name(s: &AppState) -> &'static str {
    match s.connection {
        Connection::Disconnected => "disconnected",
        Connection::Connecting => "connecting",
        Connection::Connected { .. } => "connected",
        Connection::Reconnecting => "reconnecting",
        Connection::Disconnecting => "disconnecting",
        Connection::WaitingForGames => "games",
        Connection::Error { .. } => "error",
        Connection::NoTunnel => "no-tunnel",
    }
}

/// The group made for a single executable.
fn group(s: &AppState, exe: &str) -> Option<(String, bool)> {
    let exe = exe.to_lowercase();
    s.groups
        .iter()
        .find(|g| g.group.rules.iter().any(|r| r.matcher.value() == exe))
        .map(|g| (g.group.id.clone(), g.group.enabled))
}

async fn run(args: &[&str]) -> Result<()> {
    let mut c = Client::open().await?;
    match *args {
        ["state"] => {
            if let Connection::Error { text } = &c.state.connection {
                println!("error_text={text}");
            }
            for g in &c.state.groups {
                println!(
                    "group={} enabled={} running={} direct={} pending={}",
                    g.group.name,
                    g.group.enabled,
                    g.pids.len(),
                    g.direct,
                    g.pending_restart
                );
            }
        }
        ["import", file] => {
            let text = std::fs::read_to_string(file)?;
            let name = "lab".to_owned();
            c.send(ClientMsg::ImportProfile { name, text }).await?;
            c.until(10, |s| s.profile.is_some()).await?;
        }
        ["exclude", exe] => {
            match group(&c.state, exe) {
                Some((_, true)) => {}
                Some((id, false)) => {
                    let enabled = true;
                    c.send(ClientMsg::SetGroupEnabled { id, enabled }).await?;
                }
                None => {
                    let path = exe.to_owned();
                    c.send(ClientMsg::AddExe { path }).await?;
                }
            }
            c.until(10, |s| group(s, exe).is_some_and(|g| g.1)).await?;
        }
        ["include", exe] => {
            if let Some((id, _)) = group(&c.state, exe) {
                c.send(ClientMsg::RemoveGroup { id }).await?;
                c.until(10, |s| group(s, exe).is_none()).await?;
            }
        }
        ["connect"] => {
            c.send(ClientMsg::Connect).await?;
            c.until(10, |s| name(s) == "connecting").await?;
            c.until(60, |s| matches!(name(s), "connected" | "error"))
                .await?;
            if let Connection::Error { text } = &c.state.connection {
                return Err(text.clone().into());
            }
        }
        ["disconnect", how @ ("now" | "after")] => {
            let (mode, want) = if how == "now" {
                (DisconnectMode::Now, "disconnected")
            } else {
                (DisconnectMode::AfterGames, "games")
            };
            c.send(ClientMsg::Disconnect { mode }).await?;
            c.until(20, |s| name(s) == want).await?;
        }
        ["wait", want, seconds] => {
            c.until(seconds.parse()?, |s| name(s) == want).await?;
        }
        _ => {
            println!("{HELP}");
            return Ok(());
        }
    }
    println!("state={}", name(&c.state));
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if args.is_empty() {
        println!("{HELP}");
        return;
    }
    if let Err(e) = run(&args).await {
        println!("error={e}");
        std::process::exit(1);
    }
}
