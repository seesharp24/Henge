// SPDX-License-Identifier: GPL-2.0-or-later
//! Short-lived, loopback-only EMProxy endpoint for HengeJITHelper.
//! The stock SideStore profile is public. It is not an authentication
//! boundary. Never accept non-local traffic or forward to a LAN or Internet.
use boringtun::{
    noise::{errors::WireGuardError, Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use rand_core::{OsRng, RngCore};
use std::{
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

// Public, fixed interoperability data from jkcoxson/em_proxy, fetched by
// build_emproxy.sh at a pinned Git revision. No user profile is ever read.
const SERVER: &[u8; 32] = include_bytes!(concat!(env!("HENGE_EMP_KEYS"), "/server_privatekey"));
const PEER: &[u8; 32] = include_bytes!(concat!(env!("HENGE_EMP_KEYS"), "/client_publickey"));
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const CLIENT: [u8; 4] = [10, 7, 0, 10];
const DEVICE: [u8; 4] = [10, 7, 0, 1];

fn tunnel(secret: &[u8; 32], peer: &[u8; 32]) -> Tunn {
    Tunn::new(StaticSecret::from(*secret), PublicKey::from(*peer), None, None,
              OsRng.next_u32() >> 8, None)
}

// Swapping IPv4 addresses preserves the IP and transport checksums. Keep
// ports and payload unchanged. No socket is opened for the inner traffic.
fn reflect(p: &mut [u8]) -> bool {
    if p.len() < 20 || p[0] >> 4 != 4 || !(5..=15).contains(&(p[0] & 15))
        || usize::from(p[0] & 15) * 4 > p.len()
        || usize::from(u16::from_be_bytes([p[2], p[3]])) != p.len()
        || p[12..16] != CLIENT || p[16..20] != DEVICE
    {
        return false;
    }
    p[12..16].copy_from_slice(&DEVICE);
    p[16..20].copy_from_slice(&CLIENT);
    true
}

struct Worker {
    quit: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

impl Worker {
    fn launch(socket: UdpSocket) -> io::Result<Self> {
        let wait = Some(Duration::from_millis(40));
        socket.set_read_timeout(wait)?;
        socket.set_write_timeout(wait)?;
        let quit = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&quit);
        let thread = thread::Builder::new().name("henge-emproxy".into())
            .spawn(move || serve(socket, &flag))?;
        Ok(Self { quit, thread })
    }

    fn finish(self) {
        self.quit.store(true, Ordering::Release);
        let _ = self.thread.join(); // socket is closed before returning to Swift
    }
}

fn serve(socket: UdpSocket, quit: &AtomicBool) {
    let mut wg = tunnel(SERVER, PEER);
    let mut input = vec![0u8; 65536];
    let mut plain = vec![0u8; 65536];
    let mut wire = vec![0u8; 65536 + 32];
    let mut last_peer: Option<SocketAddr> = None;
    let mut tick = Instant::now();
    let mut next_hello = tick;
    while !quit.load(Ordering::Acquire) {
        if tick.elapsed() >= Duration::from_millis(200) {
            tick = Instant::now();
            if let Some(addr) = last_peer {
                if let TunnResult::WriteToNetwork(p) = wg.update_timers(&mut wire) {
                    let _ = socket.send_to(p, addr);
                }
            }
        }
        let (n, addr) = match socket.recv_from(&mut input) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut |
                               ErrorKind::Interrupted | ErrorKind::ConnectionRefused) => continue,
            Err(_) => break,
        };
        if n == 0 || addr.ip() != IpAddr::V4(LOCAL) { continue; }
        let mut incoming = &input[..n];
        loop {
            match wg.decapsulate(Some(addr.ip()), incoming, &mut plain) {
                TunnResult::WriteToNetwork(p) => {
                    let _ = socket.send_to(p, addr);
                    last_peer = Some(addr);
                    incoming = &[]; // Drain buffered replies as required by BoringTun.
                    continue;
                }
                TunnResult::WriteToTunnelV4(p, _) => {
                    if reflect(p) {
                        last_peer = Some(addr);
                        if let TunnResult::WriteToNetwork(reply) = wg.encapsulate(p, &mut wire) {
                            let _ = socket.send_to(reply, addr);
                        }
                    }
                }
                TunnResult::Err(WireGuardError::NoCurrentSession) if Instant::now() >= next_hello => {
                    // WireGuard may still remember SideStore or a previous helper.
                    // Initiate a fresh standard handshake instead of waiting for rekey.
                    next_hello = Instant::now() + Duration::from_secs(1);
                    if let TunnResult::WriteToNetwork(hello) =
                        wg.format_handshake_initiation(&mut wire, true)
                    {
                        let _ = socket.send_to(hello, addr);
                    }
                }
                _ => {} // Drop invalid datagrams, keepalives and IPv6.
            }
            break;
        }
    }
}

static RUNNING: Mutex<Option<Worker>> = Mutex::new(None);

// The extension serializes requests. Never enable SO_REUSEPORT or start
// an asynchronous bind loop that could seize the endpoint after a failure.
#[no_mangle]
pub extern "C" fn henge_wg_start() -> i32 {
    let Ok(mut current) = RUNNING.lock() else { return -1 };
    if current.is_some() { return -1; }
    let socket = match UdpSocket::bind((LOCAL, 51820)) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::AddrInUse => return 1,
        Err(_) => return -1,
    };
    match Worker::launch(socket) {
        Ok(w) => { *current = Some(w); 0 }
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn henge_wg_stop() {
    if let Ok(mut current) = RUNNING.lock() {
        if let Some(worker) = current.take() { worker.finish(); }
    }
}

#[cfg(test)]
mod tests;
