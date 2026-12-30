//! HTTP client for the release indexes and the firmware files of the vendors.

use crate::error::Error;
use bitcoin::hashes::{sha256, Hash};
use serde::de::DeserializeOwned;
use std::time::Duration;

const USER_AGENT: &str = concat!("bwk-hwupdate/", env!("CARGO_PKG_VERSION"));
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// For a whole request: the files are a few MB at most.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

pub struct Client {
    agent: ureq::Agent,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// A client that only sends requests, redirects included, over HTTPS.
    pub fn new() -> Self {
        Self::with_https_only(true)
    }

    /// For the servers of the tests.
    #[cfg(test)]
    pub fn new_insecure() -> Self {
        Self::with_https_only(false)
    }

    fn with_https_only(https_only: bool) -> Self {
        let config = ureq::Agent::config_builder()
            .https_only(https_only)
            .user_agent(USER_AGENT)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(REQUEST_TIMEOUT))
            .build();
        Self {
            agent: config.into(),
        }
    }

    /// Fail if the answer is over `max_size` bytes, so that a server cannot fill the memory.
    pub fn get(&self, url: &str, max_size: u64) -> Result<Vec<u8>, Error> {
        read_body(self.agent.get(url).call(), url, max_size)
    }

    pub fn get_json<T: DeserializeOwned>(&self, url: &str, max_size: u64) -> Result<T, Error> {
        parse_json(&self.get(url, max_size)?, url)
    }

    pub fn post_json<T: DeserializeOwned>(
        &self,
        url: &str,
        body: &serde_json::Value,
        max_size: u64,
    ) -> Result<T, Error> {
        let response = self
            .agent
            .post(url)
            .content_type("application/json")
            .send(body.to_string());
        parse_json(&read_body(response, url, max_size)?, url)
    }

    /// Get a file and check it against the hash its vendor publishes.
    pub fn download(
        &self,
        url: &str,
        expected: sha256::Hash,
        max_size: u64,
    ) -> Result<Vec<u8>, Error> {
        let file = self.get(url, max_size)?;
        let actual = sha256::Hash::hash(&file);
        if actual != expected {
            return Err(Error::WrongHash {
                url: url.to_string(),
                expected,
                actual,
            });
        }
        Ok(file)
    }
}

fn read_body(
    response: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    url: &str,
    max_size: u64,
) -> Result<Vec<u8>, Error> {
    response
        .and_then(|mut response| {
            response
                .body_mut()
                .with_config()
                .limit(max_size)
                .read_to_vec()
        })
        .map_err(|source| match source {
            ureq::Error::BodyExceedsLimit(_) => Error::TooBig {
                url: url.to_string(),
                max_size,
            },
            source => Error::Http {
                url: url.to_string(),
                source,
            },
        })
}

fn parse_json<T: DeserializeOwned>(body: &[u8], url: &str) -> Result<T, Error> {
    serde_json::from_slice(body).map_err(|source| Error::Json {
        url: url.to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        http::{Client, USER_AGENT},
    };
    use bitcoin::hashes::sha256;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
        str::FromStr,
        thread::{self, JoinHandle},
    };

    const HELLO_SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

    struct Server {
        url: String,
        request: JoinHandle<Vec<String>>,
    }

    fn content_length(headers: &[String]) -> usize {
        headers
            .iter()
            .find_map(|line| {
                line.to_lowercase()
                    .strip_prefix("content-length: ")?
                    .parse()
                    .ok()
            })
            .unwrap_or(0)
    }

    /// Answers a single request, then returns its lines, and its body as the last one if any.
    fn serve(status: &'static str, headers: &'static str, body: &'static str) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/file", listener.local_addr().unwrap());
        let request = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request: Vec<String> = reader
                .by_ref()
                .lines()
                .map(|line| line.unwrap())
                .take_while(|line| !line.is_empty())
                .collect();
            let mut sent = vec![0; content_length(&request)];
            if !sent.is_empty() {
                reader.read_exact(&mut sent).unwrap();
                request.push(String::from_utf8(sent).unwrap());
            }
            write!(
                stream,
                "HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n{body}"
            )
            .unwrap();
            request
        });
        Server { url, request }
    }

    fn client() -> Client {
        Client::with_https_only(false)
    }

    #[test]
    fn test_get() {
        let server = serve("200 OK", "Content-Length: 5\r\n", "hello");
        assert_eq!(client().get(&server.url, 5).unwrap(), b"hello");
        let request = server.request.join().unwrap();
        assert_eq!(request[0], "GET /file HTTP/1.1");
        assert!(request
            .iter()
            .any(|line| line.to_lowercase() == format!("user-agent: {USER_AGENT}")));
    }

    #[test]
    fn test_too_big() {
        // With and without the size announced.
        for headers in ["Content-Length: 5\r\n", ""] {
            let server = serve("200 OK", headers, "hello");
            assert!(matches!(
                client().get(&server.url, 4),
                Err(Error::TooBig { url, max_size: 4 }) if url == server.url
            ));
        }
    }

    #[test]
    fn test_http_error() {
        let server = serve("404 Not Found", "Content-Length: 0\r\n", "");
        assert!(matches!(
            client().get(&server.url, 5),
            Err(Error::Http {
                source: ureq::Error::StatusCode(404),
                ..
            })
        ));
    }

    #[test]
    fn test_truncated() {
        let server = serve("200 OK", "Content-Length: 6\r\n", "hello");
        assert!(matches!(
            client().get(&server.url, 10),
            Err(Error::Http { .. })
        ));
    }

    #[test]
    fn test_https_only() {
        assert!(matches!(
            Client::new().get("http://127.0.0.1:1/file", 5),
            Err(Error::Http {
                source: ureq::Error::RequireHttpsOnly(_),
                ..
            })
        ));
    }

    #[test]
    fn test_get_json() {
        let server = serve("200 OK", "Content-Length: 5\r\n", "[1,2]");
        assert_eq!(
            client().get_json::<Vec<u8>>(&server.url, 5).unwrap(),
            vec![1, 2]
        );

        let server = serve("200 OK", "Content-Length: 5\r\n", "hello");
        assert!(matches!(
            client().get_json::<Vec<u8>>(&server.url, 5),
            Err(Error::Json { .. })
        ));
    }

    #[test]
    fn test_post_json() {
        let server = serve("200 OK", "Content-Length: 5\r\n", "[1,2]");
        let answer: Vec<u8> = client()
            .post_json(&server.url, &serde_json::json!(["00ff"]), 5)
            .unwrap();
        assert_eq!(answer, vec![1, 2]);
        let request = server.request.join().unwrap();
        assert_eq!(request[0], "POST /file HTTP/1.1");
        assert_eq!(request.last().unwrap(), "[\"00ff\"]");
    }

    #[test]
    fn test_download() {
        let expected = sha256::Hash::from_str(HELLO_SHA256).unwrap();
        let server = serve("200 OK", "Content-Length: 5\r\n", "hello");
        assert_eq!(
            client().download(&server.url, expected, 5).unwrap(),
            b"hello"
        );

        let server = serve("200 OK", "Content-Length: 5\r\n", "hellO");
        assert!(matches!(
            client().download(&server.url, expected, 5),
            Err(Error::WrongHash { expected: e, actual, .. }) if e == expected && actual != e
        ));
    }
}
