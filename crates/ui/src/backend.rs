//! What the interface talks to: the real service or the built-in demo.

use std::sync::Arc;

use vpn_ipc::{ClientMsg, ServerMsg};

#[derive(Debug)]
pub enum BackendEvent {
    /// The service cannot be reached.
    Down,
    /// The service is being started; Windows may be asking for permission.
    Starting,
    /// The service was started but has ended or does not answer.
    StartFailed(String),
    Msg(ServerMsg),
}

/// Delivers events to the UI thread. Safe to call from any thread.
pub type Sink = Arc<dyn Fn(BackendEvent) + Send + Sync>;

pub trait Backend {
    fn send(&self, msg: ClientMsg);

    /// Starts the service. Reports `Starting` and, on failure, `StartFailed`.
    fn start_service(&self);

    /// Asks the windows of these processes to close, like the × button does.
    fn close_game(&self, pids: &[u32]);

    /// Demo only: switches to a prepared situation.
    fn scene(&self, _index: usize) {}

    /// Demo only: pretends that a game has just started.
    fn demo_offer(&self) {}
}
