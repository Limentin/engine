//! Sends a request to one of the two.

use std::time::Duration;

use bytes::Bytes;
use http::header::{CONNECTION, HOST, HeaderValue};
use http::uri::Authority;
use http::{Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::handshake;
use hyper_util::rt::TokioIo;
use limentin_config::{PoolTls, PostQuantum, TlsVersion};
use limentin_tls::BackendTls;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::questions::Question;

const PATIENCE: Duration = Duration::from_secs(30);
/// Longer bodies aren't compared.
const LONGEST_BODY: usize = 16 << 20;

/// Where a gateway is: `https://10.0.0.1:8443`.
#[derive(Debug, Eq, PartialEq)]
pub struct Place {
  pub has_tls: bool,
  /// As somebody wrote it.
  pub authority: String,
  /// With a port in any case.
  address: String,
  pub port: u16,
}

impl Place {
  /// # Errors
  /// When it isn't written like this.
  pub fn parse(text: &str) -> Result<Self, String> {
    let wrong = || format!("{text:?} is no address such as http://10.0.0.1:8080");
    let uri: Uri = text.parse().map_err(|_| wrong())?;
    let has_tls = match uri.scheme_str() {
      Some("http") => false,
      Some("https") => true,
      _ => return Err(wrong()),
    };
    if !["", "/"].contains(&uri.path()) || uri.query().is_some() {
      return Err(format!("{text:?} has a path. The requests have theirs"));
    }
    let authority: &Authority = uri.authority().ok_or_else(wrong)?;
    let port = authority
      .port_u16()
      .unwrap_or(if has_tls { 443 } else { 80 });
    Ok(Self {
      has_tls,
      authority: authority.to_string(),
      address: format!("{}:{port}", authority.host()),
      port,
    })
  }

  pub fn scheme(&self) -> &'static str {
    if self.has_tls { "https" } else { "http" }
  }
}

/// What a gateway answered.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Heard {
  pub status: u16,
  /// With small letters in the names.
  pub headers: Vec<(String, String)>,
  /// `None` if it is too long.
  pub body: Option<Bytes>,
  /// The scheme and the port that were asked.
  pub scheme: &'static str,
  pub port: u16,
}

pub struct Asker {
  place: Place,
  tls: Option<BackendTls>,
}

impl Asker {
  /// # Errors
  /// When there are no authorities to check certificates with.
  pub fn new(place: Place, checks_certificates: bool) -> Result<Self, String> {
    let tls = PoolTls {
      name: None,
      authorities: None,
      names: Vec::new(),
      verify: checks_certificates,
      client: None,
      min_version: TlsVersion::V1_2,
      post_quantum: PostQuantum::Preferred,
      alpn: Vec::new(),
      start: None,
      post_quantum_certificates: false,
    };
    let tls = place
      .has_tls
      .then(|| BackendTls::load(&tls, None))
      .transpose()?;
    Ok(Self { place, tls })
  }

  /// Whether somebody is there who could answer. Two gateways that can't be reached are alike too,
  /// but nobody wants to know that.
  ///
  /// # Errors
  /// Says why not.
  pub async fn reach(&self, question: &Question) -> Result<(), String> {
    let place = format!("{}://{}", self.place.scheme(), self.place.authority);
    let connected = timeout(PATIENCE, self.connect()).await;
    let stream = connected.unwrap_or_else(|_| Err("nobody answers".to_owned()));
    let stream = stream.map_err(|error| format!("{place}: {error}"))?;
    if let Some(tls) = &self.tls {
      let secured = timeout(PATIENCE, secure(tls, stream, question)).await;
      let secured = secured.unwrap_or_else(|_| Err("no TLS in time".to_owned()));
      secured.map_err(|error| {
        let hint = match error.contains("certificate") {
          true => ". --host says which name it should be for, and --any-certificate takes any",
          false => "",
        };
        format!("{place}: {error}{hint}")
      })?;
    }
    Ok(())
  }

  async fn connect(&self) -> Result<TcpStream, String> {
    let stream = TcpStream::connect(&self.place.address).await;
    stream.map_err(|error| error.to_string())
  }

  /// # Errors
  /// Says why there is no answer.
  pub async fn ask(&self, question: &Question) -> Result<Heard, String> {
    let answer = timeout(PATIENCE, self.ask_without_end(question)).await;
    answer.unwrap_or_else(|_| Err(format!("nothing in {} seconds", PATIENCE.as_secs())))
  }

  async fn ask_without_end(&self, question: &Question) -> Result<Heard, String> {
    let stream = self.connect().await?;
    match &self.tls {
      Some(tls) => {
        let stream = secure(tls, stream, question).await?;
        self.send(stream, question).await
      }
      None => self.send(stream, question).await,
    }
  }

  async fn send(
    &self,
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
    question: &Question,
  ) -> Result<Heard, String> {
    let (mut sender, connection) = handshake(TokioIo::new(stream))
      .await
      .map_err(|error| error.to_string())?;
    let mut request = Request::new(Full::new(question.body.clone()));
    *request.method_mut() = question.method.clone();
    *request.uri_mut() = question.target.clone().into();
    *request.headers_mut() = question.all_headers();
    // What a request says about its connection is part of the question.
    let headers = request.headers_mut();
    headers
      .entry(CONNECTION)
      .or_insert(HeaderValue::from_static("close"));
    // It ends with the answer, or with the time that there is for it.
    let connection = tokio::spawn(connection);
    let answer = sender
      .send_request(request)
      .await
      .map_err(|error| error.to_string())?;
    let (head, body) = answer.into_parts();
    let body = Limited::new(body, LONGEST_BODY).collect().await;
    connection.abort();
    let body = match body {
      Ok(body) => Some(body.to_bytes()),
      Err(error) if error.is::<http_body_util::LengthLimitError>() => None,
      Err(error) => return Err(format!("the answer breaks off: {error}")),
    };
    let headers = head.headers.iter().map(|(name, value)| {
      (
        name.as_str().to_owned(),
        String::from_utf8_lossy(value.as_bytes()).into_owned(),
      )
    });
    Ok(Heard {
      status: head.status.as_u16(),
      headers: headers.collect(),
      body,
      scheme: self.place.scheme(),
      port: self.place.port,
    })
  }
}

/// Whoever is asked shows a certificate for the host of the question.
async fn secure(
  tls: &BackendTls,
  stream: TcpStream,
  question: &Question,
) -> Result<TlsStream<TcpStream>, String> {
  let host = question.header(&HOST);
  let host = host
    .parse::<Authority>()
    .map_err(|error| format!("{host}: {error}"))?;
  let connector = TlsConnector::from(tls.config(false).clone());
  let stream = connector.connect(tls.name(host.host())?, stream).await;
  stream.map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn addresses_have_a_scheme_and_no_path() {
    let place = Place::parse("https://a.test").expect("an address");
    assert_eq!(
      (place.has_tls, place.address.as_str()),
      (true, "a.test:443")
    );
    let place = Place::parse("http://[::1]:81/").expect("an address");
    assert_eq!((place.port, place.address.as_str()), (81, "[::1]:81"));
    for wrong in [
      "",
      "a.test",
      "ftp://a",
      "http://a/b",
      "http://a?b",
      "http://",
    ] {
      assert!(Place::parse(wrong).is_err(), "{wrong}");
    }
  }
}
