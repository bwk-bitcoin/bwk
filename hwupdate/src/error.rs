use bitcoin::hashes::sha256;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("request to {url} failed: {source}")]
    Http { url: String, source: ureq::Error },
    #[error("the answer of {url} is over {max_size} bytes")]
    TooBig { url: String, max_size: u64 },
    #[error("unexpected answer from {url}: {source}")]
    Json {
        url: String,
        source: serde_json::Error,
    },
    #[error("the file at {url} has the hash {actual}, {expected} was published")]
    WrongHash {
        url: String,
        expected: sha256::Hash,
        actual: sha256::Hash,
    },
}
