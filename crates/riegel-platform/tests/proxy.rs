//! Its own test binary (own process), because it sets proxy variables.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::mpsc;

use riegel_core::SyncConfig;
use riegel_platform::sync;

/// Answers one request with 404 and reports that it was reached.
fn listener() -> (String, mpsc::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (hit, seen) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let _ = hit.send(());
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
            }
            let _ = write!(
                stream,
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    (url, seen)
}

#[test]
fn loopback_http_never_goes_through_an_env_proxy() {
    let (proxy, proxy_seen) = listener();
    let (endpoint, endpoint_seen) = listener();
    // SAFETY: the only test in this binary; set before any other thread reads the environment.
    unsafe {
        for name in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            std::env::set_var(name, &proxy);
        }
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");
    }
    let config = SyncConfig {
        endpoint,
        region: "us-east-1".into(),
        bucket: "riegel".into(),
        prefix: String::new(),
        access_key_id: "k".into(),
        secret_access_key: "s".into(),
    };
    let err = sync::probe(&config).unwrap_err();
    assert!(format!("{err:#}").contains("HTTP 404"), "{err:#}");
    assert!(
        endpoint_seen.try_recv().is_ok(),
        "the endpoint was not reached directly"
    );
    assert!(proxy_seen.try_recv().is_err(), "the request went through the proxy");
}
