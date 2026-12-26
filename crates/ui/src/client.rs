//! Connection to the service over its named pipe.

use std::io;
use std::time::Duration;

use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use vpn_ipc::{ClientMsg, PROTOCOL_VERSION, ServerMsg, frame, pipe};

use crate::backend::{Backend, BackendEvent, Sink};
use crate::win;

const RETRY: Duration = Duration::from_secs(1);
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Client {
    tx: UnboundedSender<ClientMsg>,
    sink: Sink,
}

impl Client {
    /// Starts a background thread that keeps the connection open until the
    /// program ends. `start_service` allows starting the service at once if it
    /// is not running.
    pub fn start(sink: Sink, start_service: bool) -> io::Result<Self> {
        let (tx, rx) = unbounded_channel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("service client".into())
            .spawn({
                let sink = sink.clone();
                move || runtime.block_on(run(rx, sink, start_service))
            })?;
        Ok(Self { tx, sink })
    }
}

impl Backend for Client {
    fn send(&self, msg: ClientMsg) {
        let _ = self.tx.send(msg);
    }

    fn start_service(&self) {
        launch(self.sink.clone());
    }

    fn close_game(&self, pids: &[u32]) {
        win::close_windows(pids);
    }
}

/// Starts the service on a thread of its own: the call lasts as long as the
/// permission prompt of Windows stays open.
fn launch(sink: Sink) {
    tracing::info!("starting the service, Windows may ask for permission");
    sink(BackendEvent::Starting);
    std::thread::spawn(move || {
        if let Err(text) = win::start_service() {
            tracing::error!("the service did not start: {text}");
            sink(BackendEvent::StartFailed(text));
        }
    });
}

async fn run(mut commands: UnboundedReceiver<ClientMsg>, sink: Sink, mut start_service: bool) {
    let mut told_version = false;
    let mut last_error = String::new();
    loop {
        let result = session(&mut commands, &sink).await;
        if let Err(e) = &result {
            // Retried every second, so only changes are worth a line.
            let text = e.to_string();
            if text != last_error {
                tracing::info!("no connection to the service: {text}");
                last_error = text;
            }
        }
        match result {
            // The interface is closing.
            Ok(()) => return,
            Err(e) if e.kind() == io::ErrorKind::Unsupported && !told_version => {
                told_version = true;
                sink(BackendEvent::Msg(ServerMsg::Error {
                    text: "Версии программы и службы не совпадают, переустановите VPN".into(),
                }));
            }
            // A full pipe is a short-lived state, not a missing service.
            Err(e) if pipe::is_busy(&e) => {
                tokio::time::sleep(RETRY / 10).await;
                continue;
            }
            Err(e) => {
                // Only once: a refusal must not bring the prompt back.
                if std::mem::take(&mut start_service) && pipe::is_missing(&e) {
                    launch(sink.clone());
                }
            }
        }
        start_service = false;
        sink(BackendEvent::Down);
        tokio::time::sleep(RETRY).await;
    }
}

/// One connection. Returns `Ok` only when there will be no more commands.
async fn session(commands: &mut UnboundedReceiver<ClientMsg>, sink: &Sink) -> io::Result<()> {
    let (mut rx, mut tx) = tokio::io::split(pipe::connect()?);
    let version = PROTOCOL_VERSION;
    frame::write(&mut tx, &ClientMsg::Hello { version }).await?;
    match tokio::time::timeout(HELLO_TIMEOUT, frame::read::<ServerMsg>(&mut rx)).await?? {
        ServerMsg::Hello { version: v } if v == version => {}
        _ => return Err(io::ErrorKind::Unsupported.into()),
    }
    tracing::info!("connected to the service");
    // Clicks made while the service was away must not take effect now.
    while commands.try_recv().is_ok() {}

    let read = async {
        loop {
            let msg = frame::read::<ServerMsg>(&mut rx).await?;
            sink(BackendEvent::Msg(msg));
        }
    };
    let write = async {
        while let Some(msg) = commands.recv().await {
            frame::write(&mut tx, &msg).await?;
        }
        Ok(())
    };
    tokio::select! {
        r = read => r,
        r = write => r,
    }
}
