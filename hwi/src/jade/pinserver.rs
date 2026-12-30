use crate::jade::api;

use std::time::Duration;

const ALLOW_LIST_TIMEOUT: Duration = Duration::from_secs(60);

pub struct PinServerClient {
    pub client: ureq::Agent,
    allowed_urls: Option<Vec<String>>,
}

impl Default for PinServerClient {
    fn default() -> Self {
        Self::new()
    }
}

impl PinServerClient {
    pub fn new() -> Self {
        Self {
            client: ureq::Agent::new_with_defaults(),
            allowed_urls: None,
        }
    }

    /// Only send requests to these exact URLs, without following redirects.
    pub fn with_allowed_urls(allowed_urls: Vec<String>) -> Self {
        let config = ureq::Agent::config_builder()
            .max_redirects(0)
            .timeout_global(Some(ALLOW_LIST_TIMEOUT))
            .build();
        Self {
            client: config.into(),
            allowed_urls: Some(allowed_urls),
        }
    }

    fn select_url<'a>(&self, urls: &'a api::PinServerUrls) -> Result<&'a str, Error> {
        let urls = match urls {
            api::PinServerUrls::Array(urls) => urls.as_slice(),
            api::PinServerUrls::Object { url, .. } => std::slice::from_ref(url),
        };
        let first = urls.first().ok_or(Error::NoUrlProvided)?;
        match &self.allowed_urls {
            None => Ok(first),
            Some(allowed) => urls
                .iter()
                .find(|url| allowed.contains(url))
                .map(String::as_str)
                .ok_or_else(|| Error::UrlNotAllowed(urls.join(", "))),
        }
    }

    pub fn request<D>(&self, req: api::PinServerRequestParams) -> Result<D, Error>
    where
        D: serde::de::DeserializeOwned,
    {
        let url = self.select_url(&req.urls)?;
        let mut res = self.client.post(url).send_json(&req.data)?;
        res.body_mut().read_json().map_err(Error::from)
    }
}

#[derive(Debug)]
pub enum Error {
    NoUrlProvided,
    UrlNotAllowed(String),
    Client(ureq::Error),
    Server(String),
}

impl From<ureq::Error> for Error {
    fn from(e: ureq::Error) -> Self {
        Self::Client(e)
    }
}

#[cfg(test)]
mod tests {
    use crate::jade::{
        api::{AuthUserResponse, PinParams, PinServerRequestParams, PinServerUrls, Response},
        pinserver::{Error, PinServerClient},
    };

    const GET_PIN: &str = "https://j8d.io/get_pin";

    fn allow_list() -> PinServerClient {
        PinServerClient::with_allowed_urls(vec![GET_PIN.to_string()])
    }

    fn request(url: &str) -> PinServerRequestParams {
        PinServerRequestParams {
            urls: PinServerUrls::Array(vec![url.to_string()]),
            method: "POST".to_string(),
            accept: "json".to_string(),
            data: PinParams {
                data: String::new(),
            },
        }
    }

    #[test]
    fn test_allowed_url() {
        let reply: Response<AuthUserResponse> = serde_cbor::from_slice(include_bytes!(
            "../../tests/data/jade/http_request_reply.cbor"
        ))
        .unwrap();
        let AuthUserResponse::PinServerRequired { http_request } = reply.into_result().unwrap()
        else {
            panic!("expected a PIN server request");
        };
        let urls = http_request.params.urls;
        assert_eq!(allow_list().select_url(&urls).unwrap(), GET_PIN);
        assert_eq!(PinServerClient::new().select_url(&urls).unwrap(), GET_PIN);

        let urls = PinServerUrls::Array(vec!["http://a.onion/get_pin".into(), GET_PIN.into()]);
        assert_eq!(allow_list().select_url(&urls).unwrap(), GET_PIN);
    }

    #[test]
    fn test_url_not_allowed() {
        for url in [
            "https://pin.example.com/get_pin",
            "http://j8d.io/get_pin",
            "https://j8d.io.example.com/get_pin",
            "https://j8d.io/get_pin/../x",
        ] {
            assert!(matches!(
                allow_list().request::<PinParams>(request(url)),
                Err(Error::UrlNotAllowed(refused)) if refused == url
            ));
            assert_eq!(
                PinServerClient::new()
                    .select_url(&request(url).urls)
                    .unwrap(),
                url
            );
        }
        assert!(matches!(
            allow_list().select_url(&PinServerUrls::Array(Vec::new())),
            Err(Error::NoUrlProvided)
        ));
    }
}
