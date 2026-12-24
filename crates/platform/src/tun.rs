//! The wintun adapter.

use std::io;
use std::sync::Arc;

use wintun_bindings::{Adapter, Session};

const ADAPTER_NAME: &str = "VPN Tunnel";
const TUNNEL_TYPE: &str = "VPN";
/// Fixed, so Windows recognises the adapter as the same network every time.
const ADAPTER_GUID: u128 = 0x6f1d_2c0e_93b4_4b57_a1c8_52d7_7e30_b9a4;
/// 8 MiB per direction.
const RING_CAPACITY: u32 = 0x80_0000;

/// Windows removes the adapter, its addresses and routes when this is dropped
/// or the process ends.
pub struct Tun {
    session: Arc<Session>,
    luid: u64,
}

impl Tun {
    /// Loads `wintun.dll` from the directory of the running executable only.
    pub fn create() -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let dll = exe.with_file_name("wintun.dll");
        if !dll.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "Рядом с программой нет файла wintun.dll",
            ));
        }
        // SAFETY: the full path points to the signed driver library installed
        // next to our executable, in a directory only administrators can write.
        let wintun = unsafe { wintun_bindings::load_from_path(&dll) }.map_err(io::Error::other)?;
        let adapter = Adapter::create(&wintun, ADAPTER_NAME, TUNNEL_TYPE, Some(ADAPTER_GUID))
            .map_err(io::Error::other)?;
        // SAFETY: every bit pattern of this union is a valid u64.
        let luid = unsafe { adapter.get_luid().Value };
        let session = adapter
            .start_session(RING_CAPACITY)
            .map_err(io::Error::other)?;
        Ok(Self { session, luid })
    }

    pub fn luid(&self) -> u64 {
        self.luid
    }

    /// Blocks until a packet arrives; fails once [`Tun::shutdown`] is called.
    pub fn receive<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        let mut packet = self.session.receive_blocking().map_err(io::Error::other)?;
        Ok(f(packet.bytes_mut()))
    }

    /// Hands a packet to Windows. A full ring drops it, like a real network.
    pub fn send(&self, packet: &[u8]) {
        let Ok(len) = u16::try_from(packet.len()) else {
            return;
        };
        if len == 0 {
            return;
        }
        if let Ok(mut p) = self.session.allocate_send_packet(len) {
            p.bytes_mut().copy_from_slice(packet);
            self.session.send_packet(p);
        }
    }

    pub fn shutdown(&self) {
        let _ = self.session.shutdown();
    }
}
