use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use replaywg::*;
use std::net::UdpSocket;
use std::time::Duration;

// The client side of the Loopback.conf on the phone.
const CLIENT_PRIVATE: &str = "AIIeeUDvk3NeAFJ9BWCQvPJize/9WZibMnGJ/0rt5k4=";
const SERVER_PUBLIC: &str = "kHDoekeYhBvfW9a9UQ+UCmpbG423eejTjcjW+DT+JF0=";

fn client() -> Tunn {
    Tunn::new(StaticSecret::from(key(CLIENT_PRIVATE)), PublicKey::from(key(SERVER_PUBLIC)), None, None, 7, None).unwrap()
}

fn packet() -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[3] = 28;
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 7, 0, 10]);
    p[16..20].copy_from_slice(&[10, 7, 0, 1]);
    p
}

/// Runs the client until the swapped packet comes back.
fn roundtrip(tun: &mut Tunn, sock: &UdpSocket) -> bool {
    let (mut out, mut buf) = (vec![0u8; 2048], vec![0u8; 2048]);
    for _ in 0..6 {
        if let TunnResult::WriteToNetwork(m) = tun.encapsulate(&packet(), &mut out) {
            sock.send(m).unwrap();
        }
        while let Ok(n) = sock.recv(&mut buf) {
            let mut dst = vec![0u8; 2048];
            match tun.decapsulate(None, &buf[..n], &mut dst) {
                TunnResult::WriteToNetwork(m) => {
                    sock.send(m).unwrap();
                    let mut more = vec![0u8; 2048];
                    while let TunnResult::WriteToNetwork(m) = tun.decapsulate(None, &[], &mut more) {
                        sock.send(m).unwrap();
                    }
                }
                TunnResult::WriteToTunnelV4(p, _) => {
                    assert_eq!(&p[12..16], &[10, 7, 0, 1]);
                    assert_eq!(&p[16..20], &[10, 7, 0, 10]);
                    return true;
                }
                _ => {}
            }
        }
    }
    false
}

#[test]
fn reflects_and_recovers() {
    assert_eq!(PublicKey::from(&StaticSecret::from(key(SERVER_PRIVATE))).to_bytes(), key(SERVER_PUBLIC));
    assert_eq!(PublicKey::from(&StaticSecret::from(key(CLIENT_PRIVATE))).to_bytes(), key(CLIENT_PUBLIC));
    replay_wg_start();
    std::thread::sleep(Duration::from_millis(200));
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.connect("127.0.0.1:51820").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let mut tun = client();
    assert!(roundtrip(&mut tun, &sock), "first handshake");
    assert!(roundtrip(&mut tun, &sock), "existing session");
    // A second client session, as after WireGuard reconnects.
    std::thread::sleep(Duration::from_millis(1100));
    assert!(roundtrip(&mut client(), &sock), "new session");
    assert!(replay_wg_reflected() >= 3);
}
