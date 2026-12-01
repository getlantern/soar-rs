//! On the TLS port, the server holds a stream's first record and sends a slow one on a fresh
//! connection, so a destination's handshake deadline starts with the handshake.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use soar::client::{Client, ClientConfig, TcpMode};
use soar::server::{DialPolicy, ServerConfig, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const ZONE: &str = "t.example.com";

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// What one connection to the origin received, and when it was accepted.
#[derive(Clone, Default)]
struct Conn {
    at: Option<Instant>,
    got: Vec<u8>,
    closed: bool,
}

type Conns = Arc<Mutex<Vec<Conn>>>;

/// A destination that records each connection. With greet, it speaks first. With once, it stops
/// listening after its first connection, so a second dial is refused.
async fn start_origin(greet: bool, once: bool) -> (String, u16, Conns) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let conns: Conns = Arc::default();
    let cs = conns.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ln.accept().await {
            let i = {
                let mut v = cs.lock().unwrap();
                v.push(Conn {
                    at: Some(Instant::now()),
                    ..Conn::default()
                });
                v.len() - 1
            };
            let cs = cs.clone();
            tokio::spawn(async move {
                if greet {
                    let _ = s.write_all(b"220 hi\r\n").await;
                }
                let mut b = [0u8; 4096];
                loop {
                    match s.read(&mut b).await {
                        Ok(0) | Err(_) => {
                            cs.lock().unwrap()[i].closed = true;
                            return;
                        }
                        Ok(n) => cs.lock().unwrap()[i].got.extend_from_slice(&b[..n]),
                    }
                }
            });
            if once {
                return;
            }
        }
    });
    (addr.to_string(), addr.port(), conns)
}

async fn start(tls_port: u16, first_record_wait: Duration) -> Client {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = sock.local_addr().unwrap().to_string();
    let dial = DialPolicy {
        allow_ports: None,
        allow_private: true,
        tls_port,
        first_record_wait,
        ..DialPolicy::default()
    };
    tokio::spawn(serve(sock, ServerConfig::new(ZONE, key()), dial));
    let mut cfg = ClientConfig::new(ZONE, key().verifying_key(), &[&server]);
    cfg.tcp = TcpMode::Off;
    Client::new(cfg).await.unwrap()
}

/// A TLS handshake record holding a 300-byte body.
fn hello() -> Vec<u8> {
    let mut r = vec![22, 3, 1, 1, 44];
    r.extend((0..300).map(|i| i as u8));
    r
}

async fn wait_for(conns: &Conns, what: &str, f: impl Fn(&[Conn]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !f(&conns.lock().unwrap()) {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A ClientHello sent in pieces over 2 s reaches the destination whole on a second connection,
/// at once after that connection was made; the first carries nothing.
#[tokio::test(flavor = "multi_thread")]
async fn slow_client_hello_gets_a_fresh_connection() {
    let (dest, port, conns) = start_origin(false, false).await;
    let c = start(port, Duration::from_secs(60)).await;
    let mut conn = c.connect(&dest).await.unwrap();
    let h = hello();
    conn.write_all(&h[..3]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    conn.write_all(&h[3..100]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    conn.write_all(&h[100..]).await.unwrap();
    wait_for(&conns, "the hello on a second connection", |v| {
        v.len() == 2 && v[1].got.len() == h.len()
    })
    .await;
    let v = conns.lock().unwrap().clone();
    assert_eq!(v[1].got, h);
    assert!(v[0].got.is_empty(), "the first connection carried data");
    assert!(
        v[1].at.unwrap() > v[0].at.unwrap() + Duration::from_millis(1500),
        "the second connection was made before the hello was whole"
    );
}

/// A hello sent at once, and a stream whose first bytes aren't TLS (even one starting with the
/// handshake type), keep the first connection.
#[tokio::test(flavor = "multi_thread")]
async fn prompt_or_non_tls_first_bytes_keep_the_connection() {
    for first in [
        hello(),
        b"GET / HTTP/1.1\r\n\r\n".to_vec(),
        vec![22, 0, 9, 9, 9, 9],
    ] {
        let (dest, port, conns) = start_origin(false, false).await;
        let c = start(port, Duration::from_secs(60)).await;
        let mut conn = c.connect(&dest).await.unwrap();
        if first != hello() {
            // Late, so only its not being TLS keeps it from a redial.
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        conn.write_all(&first).await.unwrap();
        wait_for(&conns, "the first bytes", |v| {
            v.first().is_some_and(|c| c.got.len() == first.len())
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let v = conns.lock().unwrap().clone();
        assert_eq!(v.len(), 1, "redialed for {:?}", &first[..3]);
        assert_eq!(v[0].got, first);
    }
}

/// When the redial is refused, the slow hello still goes through the first connection.
#[tokio::test(flavor = "multi_thread")]
async fn failed_redial_keeps_the_first_connection() {
    let (dest, port, conns) = start_origin(false, true).await;
    let c = start(port, Duration::from_secs(60)).await;
    let mut conn = c.connect(&dest).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let h = hello();
    conn.write_all(&h).await.unwrap();
    wait_for(&conns, "the hello on the first connection", |v| {
        v.first().is_some_and(|c| c.got == h)
    })
    .await;
}

/// A connection whose first record never comes is closed after first_record_wait.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_for_the_first_record_ends() {
    let (dest, port, conns) = start_origin(false, false).await;
    let c = start(port, Duration::from_millis(500)).await;
    let _conn = c.connect(&dest).await.unwrap();
    wait_for(&conns, "the idle connection to close", |v| {
        v.first().is_some_and(|c| c.closed && c.got.is_empty())
    })
    .await;
}

/// On any other port the relay starts at once, so a destination that speaks first is heard.
#[tokio::test(flavor = "multi_thread")]
async fn destination_first_on_another_port() {
    let (dest, _, _) = start_origin(true, false).await;
    let c = start(443, Duration::from_secs(60)).await;
    let mut conn = c.connect(&dest).await.unwrap();
    let mut b = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(10), conn.read_exact(&mut b))
        .await
        .expect("the greeting never came")
        .unwrap();
    assert_eq!(&b, b"220 hi\r\n");
}

/// A client that finishes the stream partway through its first record still has what it sent
/// delivered, and the destination sees the end.
#[tokio::test(flavor = "multi_thread")]
async fn client_finishing_mid_record_is_relayed() {
    let (dest, port, conns) = start_origin(false, false).await;
    let c = start(port, Duration::from_secs(60)).await;
    let mut conn = c.connect(&dest).await.unwrap();
    let h = hello();
    conn.write_all(&h[..50]).await.unwrap();
    conn.shutdown().await.unwrap();
    wait_for(&conns, "the partial record and the end", |v| {
        v.iter().any(|c| c.got == h[..50] && c.closed)
    })
    .await;
}
