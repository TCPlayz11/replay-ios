//! A tiny WireGuard responder on 127.0.0.1:51820. The WireGuard app (tunnel
//! "Loopback") sends it every packet for 10.7.0.1; each one goes back with its
//! source and destination addresses swapped, so the phone ends up talking to itself.

use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

// The published loopback keys that Loopback.conf / SideStore.conf pair with.
// The tunnel only ever carries this phone's own packets over 127.0.0.1.
pub const SERVER_PRIVATE: &str = "UI+sCDEketXDq6vOAidLe0mYiHogMh1TA2zg3CqlxEA=";
pub const CLIENT_PUBLIC: &str = "ow01dGyrgRSrjln9bGb6fx0FwY5XKSVMTaoKQ2GDSkM=";
const ADDRESS: &str = "127.0.0.1:51820";

static STARTED: AtomicBool = AtomicBool::new(false);
static REFLECTED: AtomicU64 = AtomicU64::new(0);

pub fn key(text: &str) -> [u8; 32] {
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()
        .and_then(|b| b.try_into().ok())
        .expect("a 32-byte key")
}

fn tunnel() -> Option<Tunn> {
    Tunn::new(
        StaticSecret::from(key(SERVER_PRIVATE)),
        PublicKey::from(key(CLIENT_PUBLIC)),
        None,
        None,
        1,
        None,
    )
    .ok()
}

fn serve(socket: &UdpSocket) {
    let Some(mut tun) = tunnel() else { return };
    let mut input = vec![0u8; 65536];
    let mut output = vec![0u8; 65536];
    let mut scratch = vec![0u8; 65536];
    let mut failures = 0;
    let mut last_handshake: Option<Instant> = None;

    loop {
        let (length, from) = match socket.recv_from(&mut input) {
            Ok(got) => got,
            Err(_) => {
                // iOS can invalidate sockets after suspension; rebind if so.
                failures += 1;
                if failures > 20 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        failures = 0;

        match tun.decapsulate(Some(from.ip()), &input[..length], &mut output) {
            TunnResult::WriteToTunnelV4(packet, _) => {
                if packet.len() < 20 {
                    continue;
                }
                // Swapping the addresses leaves IPv4, TCP and UDP checksums valid.
                let (source, destination) = packet[12..20].split_at_mut(4);
                source.swap_with_slice(destination);
                if let TunnResult::WriteToNetwork(reply) = tun.encapsulate(packet, &mut scratch) {
                    let _ = socket.send_to(reply, from);
                    REFLECTED.fetch_add(1, Ordering::Relaxed);
                }
            }
            TunnResult::WriteToNetwork(reply) => {
                let _ = socket.send_to(reply, from);
                // Flush anything queued behind the handshake.
                while let TunnResult::WriteToNetwork(more) = tun.decapsulate(None, &[], &mut scratch) {
                    let _ = socket.send_to(more, from);
                }
            }
            TunnResult::Err(_) => {
                // Data under keys we don't have (the app restarted while WireGuard
                // kept its session): start a handshake instead of waiting.
                let data = length >= 32 && input[0] == 4;
                if data && last_handshake.map_or(true, |t| t.elapsed() > Duration::from_secs(2)) {
                    last_handshake = Some(Instant::now());
                    if let TunnResult::WriteToNetwork(hello) =
                        tun.format_handshake_initiation(&mut scratch, true)
                    {
                        let _ = socket.send_to(hello, from);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Starts the responder once. Safe to call again.
#[no_mangle]
pub extern "C" fn replay_wg_start() {
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    std::thread::spawn(|| loop {
        if let Ok(socket) = UdpSocket::bind(ADDRESS) {
            serve(&socket);
        }
        // Port held by another app, or the socket died: try again shortly.
        std::thread::sleep(Duration::from_secs(2));
    });
}

/// Packets sent back so far, for the Settings screen.
#[no_mangle]
pub extern "C" fn replay_wg_reflected() -> u64 {
    REFLECTED.load(Ordering::Relaxed)
}
