//! Serves the interface over the named pipe.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::{broadcast, mpsc, oneshot};
use vpn_ipc::{ClientMsg, PROTOCOL_VERSION, ServerMsg, frame, pipe};

const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub enum Request {
    /// A new client wants the current situation.
    Greet(oneshot::Sender<Vec<ServerMsg>>),
    /// A command and where to report its failure.
    Command(ClientMsg, mpsc::Sender<ServerMsg>),
}

pub type Events = broadcast::Sender<Arc<ServerMsg>>;

/// `next` is the first instance of the pipe.
pub async fn run(
    mut next: NamedPipeServer,
    requests: mpsc::Sender<Request>,
    events: Events,
) -> io::Result<()> {
    loop {
        if let Err(e) = next.connect().await {
            tracing::warn!("pipe connect: {e}");
        } else {
            let (requests, events) = (requests.clone(), events.subscribe());
            let client = next;
            tokio::spawn(async move {
                tracing::info!("interface connected");
                match serve(client, requests, events).await {
                    Ok(()) => tracing::info!("interface left"),
                    Err(e) => tracing::info!("interface left: {e}"),
                }
            });
        }
        next = loop {
            match pipe::create_server(false) {
                Ok(p) => break p,
                // All instances are in use.
                Err(e) => {
                    tracing::warn!("pipe instance: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        };
    }
}

async fn serve(
    stream: NamedPipeServer,
    requests: mpsc::Sender<Request>,
    mut events: broadcast::Receiver<Arc<ServerMsg>>,
) -> io::Result<()> {
    let (mut rx, mut tx) = tokio::io::split(stream);
    let hello = tokio::time::timeout(HELLO_TIMEOUT, frame::read::<ClientMsg>(&mut rx)).await??;
    let version = PROTOCOL_VERSION;
    write(&mut tx, &ServerMsg::Hello { version }).await?;
    if !matches!(hello, ClientMsg::Hello { version: v } if v == version) {
        return Err(io::Error::other("protocol version mismatch"));
    }

    let (replies, mut own) = mpsc::channel(16);
    let commands = requests.clone();
    // Reading a frame must not be interrupted half-way, so it gets a task.
    let mut reader = tokio::spawn(async move {
        loop {
            let msg = frame::read::<ClientMsg>(&mut rx).await?;
            let request = Request::Command(msg, replies.clone());
            if commands.send(request).await.is_err() {
                return Err::<(), _>(io::ErrorKind::BrokenPipe.into());
            }
        }
    });

    let result = async {
        greet(&requests, &mut tx).await?;
        loop {
            tokio::select! {
                end = &mut reader => return end.map_err(io::Error::other)?,
                Some(msg) = own.recv() => write(&mut tx, &msg).await?,
                event = events.recv() => match event {
                    Ok(msg) => write(&mut tx, &msg).await?,
                    // Too slow: skip to the current situation.
                    Err(broadcast::error::RecvError::Lagged(_)) => greet(&requests, &mut tx).await?,
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                },
            }
        }
    }
    .await;
    reader.abort();
    result
}

type Writer = tokio::io::WriteHalf<NamedPipeServer>;

/// A client that stops reading is disconnected.
async fn write(tx: &mut Writer, msg: &ServerMsg) -> io::Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, frame::write(tx, msg)).await?
}

async fn greet(requests: &mpsc::Sender<Request>, tx: &mut Writer) -> io::Result<()> {
    let (reply, answer) = oneshot::channel();
    let closed = |_| io::Error::from(io::ErrorKind::BrokenPipe);
    requests
        .send(Request::Greet(reply))
        .await
        .map_err(|_| closed(()))?;
    for msg in answer.await.map_err(|_| closed(()))? {
        write(tx, &msg).await?;
    }
    Ok(())
}
