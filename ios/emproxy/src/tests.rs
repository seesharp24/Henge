// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;

fn probe() -> [u8; 44] {
    let mut p = [0; 44];
    p[0] = 0x45;
    p[3] = 44;
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&CLIENT);
    p[16..20].copy_from_slice(&DEVICE);
    p[20..28].copy_from_slice(&[0xc1, 0x11, 0xd2, 0x22, 0, 24, 0, 0]);
    p[28..].copy_from_slice(b"henge loop check");
    p
}

#[test]
fn only_the_stock_ipv4_pair_is_reflected() {
    let p = probe();
    for n in 0..p.len() { assert!(!reflect(&mut p.clone()[..n])); }
    for i in [0usize, 3, 12, 13, 14, 15, 16, 17, 18, 19] {
        let mut bad = p;
        bad[i] ^= 0x40;
        assert!(!reflect(&mut bad));
    }
    for protocol in [6u8, 17] {
        let mut reply = p;
        reply[9] = protocol;
        let before = reply;
        assert!(reflect(&mut reply));
        assert_eq!(reply[12..16], DEVICE);
        assert_eq!(reply[16..20], CLIENT);
        assert_eq!(reply[..12], before[..12]);
        assert_eq!(reply[20..], before[20..]);
        assert!(!reflect(&mut reply));
    }
}

// Exercise actual BoringTun peers and the actual UDP worker on private,
// ephemeral loopback sockets. This test does not require the iPad VPN.
#[test]
fn wireguard_roundtrip_restart_and_port_release() {
    let client_secret = include_bytes!(concat!(env!("HENGE_EMP_KEYS"), "/client_privatekey"));
    let server_public = PublicKey::from(&StaticSecret::from(*SERVER));
    assert!(PublicKey::from(&StaticSecret::from(*client_secret)).as_bytes() == PEER);
    let mut wg = tunnel(client_secret, server_public.as_bytes());
    let client = UdpSocket::bind((LOCAL, 0)).unwrap();
    client.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
    let mut socket = UdpSocket::bind((LOCAL, 0)).unwrap();
    let endpoint = socket.local_addr().unwrap();
    client.connect(endpoint).unwrap();
    let mut wire = [0u8; 4096];
    let mut decoded = [0u8; 4096];
    // Second pass keeps the client's established session but restarts the server.
    for pass in 0..2 {
        let mut packet = probe();
        packet[43] = pass;
        let mut expected = packet;
        assert!(reflect(&mut expected));
        let server = Worker::launch(socket).unwrap();
        assert!(UdpSocket::bind(endpoint).is_err());
        let mut ok = false;
        let mut send = true;
        for _ in 0..24 {
            if send {
                if let TunnResult::WriteToNetwork(p) = wg.encapsulate(&packet, &mut wire) {
                    client.send(p).unwrap();
                }
                send = false;
            }
            let n = match client.recv(&mut wire) {
                Ok(n) => n,
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => { send = true; continue; }
                Err(e) => panic!("local test socket {e}"),
            };
            let mut input = &wire[..n];
            loop {
                match wg.decapsulate(Some(endpoint.ip()), input, &mut decoded) {
                    TunnResult::WriteToNetwork(p) => {
                        client.send(p).unwrap();
                        input = &[];
                    }
                    TunnResult::WriteToTunnelV4(p, _) => {
                        // A duplicate from the first peer cannot satisfy a restart.
                        if p.last() != expected.last() { break; }
                        assert_eq!(&p[..], &expected[..]);
                        ok = true;
                        break;
                    }
                    _ => break,
                }
            }
            if ok { break; }
        }
        server.finish();
        socket = UdpSocket::bind(endpoint).expect("worker must release port before returning");
        assert!(ok, "no reflected IPv4 packet in pass {pass}");
    }
}
