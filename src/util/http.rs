use crate::error::Error;
use reqwest::{RequestBuilder, Response, StatusCode};

/// The largest response body read from Boltz or Esplora.
pub(crate) const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A response whose body has been read in full.
pub(crate) struct HttpResponse {
    pub status: StatusCode,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn lossy_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// The client used when the caller does not bring one: it never follows a
/// redirect and gives up on a connection after [`CONNECT_TIMEOUT`].
///
/// In the browser, `fetch` decides about redirects; [`send`] refuses the
/// answer of one.
pub(crate) fn client() -> reqwest::Client {
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .expect("static HTTP client configuration is valid")
    }
    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    {
        reqwest::Client::new()
    }
}

/// Sends `request` and reads at most `limit` bytes of its body.
///
/// Every request of the crate goes through here. A redirect is an error,
/// whether the client stopped at it or followed it, and so is a body over
/// `limit`. The deadline is the request's own timeout, which covers reading
/// the body.
pub(crate) async fn send(request: RequestBuilder, limit: usize) -> Result<HttpResponse, Error> {
    let (client, request) = request.build_split();
    let request = request?;
    let url = request.url().clone();
    let response = client.execute(request).await?;
    let status = response.status();
    if status.is_redirection() || response.url() != &url {
        return Err(Error::HTTP(format!(
            "Redirects are not followed (status {status})"
        )));
    }
    let body = read_body(response, limit).await?;
    Ok(HttpResponse { status, body })
}

fn too_large(limit: usize) -> Error {
    Error::HTTP(format!("Response body exceeds {limit} bytes"))
}

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
async fn read_body(mut response: Response, limit: usize) -> Result<Vec<u8>, Error> {
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(too_large(limit));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            return Err(too_large(limit));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
async fn read_body(response: Response, limit: usize) -> Result<Vec<u8>, Error> {
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(too_large(limit));
    }
    let body = response.bytes().await?;
    if body.len() > limit {
        return Err(too_large(limit));
    }
    Ok(body.to_vec())
}

#[cfg(test)]
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
pub(crate) mod test_server {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A local server that answers every connection with `handler`.
    pub(crate) struct TestServer {
        pub url: String,
        hits: Arc<AtomicUsize>,
    }

    impl TestServer {
        pub fn start<F>(handler: F) -> Self
        where
            F: Fn(TcpStream, String) + Send + Sync + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let hits = Arc::new(AtomicUsize::new(0));
            let counter = hits.clone();
            let handler = Arc::new(handler);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    counter.fetch_add(1, Ordering::SeqCst);
                    let handler = handler.clone();
                    std::thread::spawn(move || {
                        let request = read_request(&mut stream);
                        handler(stream, request);
                    });
                }
            });
            Self { url, hits }
        }

        /// Answers every request with `status` and `body`.
        pub fn respond(status: &'static str, body: impl Into<String>) -> Self {
            let body = body.into();
            Self::start(move |mut stream, _| {
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            })
        }

        pub fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    fn read_request(stream: &mut TcpStream) -> String {
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => request.extend_from_slice(&buf[..n]),
            }
        }
        let text = String::from_utf8_lossy(&request).into_owned();
        let header_end = text.find("\r\n\r\n").map_or(text.len(), |i| i + 4);
        let length = text
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        while request.len() < header_end + length {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => request.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&request).into_owned()
    }
}

#[cfg(test)]
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
mod tests {
    use super::test_server::TestServer;
    use super::*;
    use std::io::Write;
    use std::time::{Duration, Instant};

    const SHORT: Duration = Duration::from_millis(500);

    fn get(url: &str) -> RequestBuilder {
        client().get(url).timeout(SHORT)
    }

    #[tokio::test]
    async fn stalled_answer_times_out() {
        let server = TestServer::start(|_stream, _| std::thread::sleep(Duration::from_secs(5)));
        let started = Instant::now();
        let result = send(get(&server.url), MAX_RESPONSE_BYTES).await;
        assert!(matches!(result, Err(Error::HTTP(_))));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn stalled_body_times_out() {
        let server = TestServer::start(|mut stream, _| {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"a\":");
            let _ = stream.flush();
            std::thread::sleep(Duration::from_secs(5));
        });
        let started = Instant::now();
        let result = send(get(&server.url), MAX_RESPONSE_BYTES).await;
        assert!(matches!(result, Err(Error::HTTP(_))));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn redirect_is_refused_and_not_followed() {
        let target = TestServer::respond("200 OK", "{}");
        for status in [
            "302 Found",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let location = target.url.clone();
            let server = TestServer::start(move |mut stream, _| {
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nlocation: {location}/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
            });
            let post = client().post(&server.url).timeout(SHORT).body("{}");
            let result = send(post, MAX_RESPONSE_BYTES).await;
            assert!(matches!(result, Err(Error::HTTP(_))), "{status}");
        }
        assert_eq!(target.hits(), 0);
    }

    #[tokio::test]
    async fn redirect_followed_by_the_callers_client_is_refused() {
        let target = TestServer::respond("200 OK", "{}");
        let location = target.url.clone();
        let server = TestServer::start(move |mut stream, _| {
            let _ = write!(
                stream,
                "HTTP/1.1 302 Found\r\nlocation: {location}/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            );
        });
        let following = reqwest::Client::new().get(&server.url).timeout(SHORT);
        let result = send(following, MAX_RESPONSE_BYTES).await;
        assert!(matches!(result, Err(Error::HTTP(_))));
    }

    #[tokio::test]
    async fn announced_oversized_body_is_refused() {
        let server = TestServer::respond("200 OK", "x".repeat(65));
        let result = send(get(&server.url), 64).await;
        assert!(matches!(result, Err(Error::HTTP(m)) if m.contains("exceeds")));
    }

    #[tokio::test]
    async fn oversized_body_without_length_is_refused_while_reading() {
        let server = TestServer::start(|mut stream, _| {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n");
            let chunk = format!("{:x}\r\n{}\r\n", 1024, "x".repeat(1024));
            for _ in 0..1024 {
                if stream.write_all(chunk.as_bytes()).is_err() {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n");
        });
        let result = send(get(&server.url), 4096).await;
        assert!(matches!(result, Err(Error::HTTP(m)) if m.contains("exceeds")));
    }

    #[tokio::test]
    async fn body_within_the_limit_is_returned() {
        let server = TestServer::respond("404 Not Found", "{\"error\":\"x\"}");
        let response = send(get(&server.url), 64).await.unwrap();
        assert_eq!(response.status, StatusCode::NOT_FOUND);
        assert_eq!(response.lossy_text(), "{\"error\":\"x\"}");
    }
}
