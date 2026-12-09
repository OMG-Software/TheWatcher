//! A one-shot local HTTP server for the webhook client tests: accepts
//! connections on 127.0.0.1, records each raw request and answers with a fixed
//! response (or never answers).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

pub struct HttpListener {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    thread: Option<JoinHandle<()>>,
}

fn read_request(stream: &mut TcpStream) -> String {
    // Read until the head and the Content-Length bytes of the body are in.
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut data = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(head_end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..head_end]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if data.len() >= head_end + 4 + length {
                break;
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(count) => data.extend_from_slice(&chunk[..count]),
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

impl HttpListener {
    /// Serves `connections` connections, answering each with `response` (raw
    /// bytes, sent as they are); `None` reads the request and then holds the
    /// connection open without answering until the listener is dropped.
    pub fn start(connections: usize, response: Option<&'static str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a local port");
        let address = listener.local_addr().expect("local address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let thread = std::thread::spawn(move || {
            let mut held = Vec::new();
            for _ in 0..connections {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let request = read_request(&mut stream);
                recorded.lock().unwrap_or_else(PoisonError::into_inner).push(request);
                match response {
                    Some(bytes) => {
                        stream.write_all(bytes.as_bytes()).ok();
                        stream.flush().ok();
                    }
                    None => held.push(stream),
                }
            }
            // Keep unanswered connections open until the test is over.
            if !held.is_empty() {
                std::thread::sleep(Duration::from_millis(1500));
            }
        });
        Self {
            address,
            requests,
            thread: Some(thread),
        }
    }

    pub fn port(&self) -> u16 {
        self.address.port()
    }

    /// The raw requests received so far.
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Waits for the server thread to finish its connections.
    pub fn finish(mut self) -> Vec<String> {
        if let Some(thread) = self.thread.take() {
            thread.join().ok();
        }
        self.requests()
    }
}
