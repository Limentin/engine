use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use aws_lc_rs::digest;
use limentin_base::Name;
use limentin_config::{self as config, ClientCertificates, Config, Http3, TlsVersion};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
  ClientHello, ResolvesServerCert, ServerSessionMemoryCache, StoresServerSessions,
  WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{
  DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig, SignatureScheme,
};

use crate::backend::{BackendTls, in_bytes};
use crate::certificate::{Certificate, CertificateStatus, read_chain};
use crate::counts::Counts;
use crate::tickets::{Keys, TicketKey, Tickets};
use crate::{believing_only_post_quantum, provider, read, versions, wrong};

/// Everything that a config says about TLS, with its files read.
pub struct Tls {
  all: HashMap<SocketAddr, Arc<Listener>>,
  /// The same as for the address, but with what the stream speaks.
  streams: HashMap<(Name, SocketAddr), Arc<ServerConfig>>,
  backends: HashMap<Name, Arc<BackendTls>>,
  /// Of the proxies that a forward proxy asks.
  next_proxies: HashMap<Name, Arc<BackendTls>>,
  certificates: Vec<Arc<Certificate>>,
  ticket_keys: Arc<Keys>,
  /// Every file that was read, with its state at that time.
  files: Vec<(PathBuf, Option<Stamp>)>,
}

/// The TLS side of one address.
pub struct Listener {
  pub config: Arc<ServerConfig>,
  /// The same for HTTP/3, which always is TLS 1.3.
  pub http3: Option<Arc<ServerConfig>>,
  pub counts: Arc<Counts>,
  chooser: Arc<Chooser>,
  sessions: Sessions,
}

pub type Stamp = (SystemTime, u64);

/// What lets a client come back without a whole handshake. It outlives a reload, but only while the
/// demands on clients are the same: who comes back isn't asked for a certificate again.
#[derive(Clone)]
struct Sessions {
  tickets: Arc<Tickets>,
  /// Early data needs sessions that can be used only once: a copy of the same bytes, sent again by
  /// somebody else, doesn't get through.
  once: Arc<dyn StoresServerSessions>,
}

/// How many clients of one address can come back with early data. The oldest are forgotten.
const EARLY_SESSIONS: usize = 10_000;

impl Tls {
  /// Reads all files, so not for a thread that serves requests.
  ///
  /// # Errors
  /// Says which file is wrong.
  pub fn load(config: &Config, before: Option<&Self>) -> Result<Self, String> {
    let files = files(config);
    let ticket_keys = before.map(|before| Arc::clone(&before.ticket_keys));
    let ticket_keys = ticket_keys.unwrap_or_default();
    let mut certificates = HashMap::new();
    for certificate in &config.certificates {
      let loaded = Arc::new(Certificate::load(certificate)?);
      certificates.insert(certificate.name.clone(), loaded);
    }
    let for_devices = |address: &SocketAddr| {
      let mut mqtt = config.mqtt.iter().filter(|one| one.enabled);
      mqtt.any(|one| one.listen.contains(address))
    };
    let mut all: HashMap<SocketAddr, Arc<Listener>> = HashMap::new();
    for listener in &config.listeners {
      let Some(tls) = &listener.tls else { continue };
      let before = before.and_then(|before| before.all.get(&listener.address));
      let mut loaded = Listener::load(listener, tls, &certificates, &ticket_keys, before)
        .map_err(|error| format!("{}: {error}", listener.address))?;
      if for_devices(&listener.address) {
        Arc::make_mut(&mut loaded.config).alpn_protocols = vec![b"mqtt".to_vec()];
      }
      all.insert(listener.address, Arc::new(loaded));
    }
    let mut streams = HashMap::new();
    for stream in config.streams.iter().filter(|stream| !stream.pass_tls) {
      for address in &stream.listen {
        let Some(listener) = all.get(address) else {
          continue;
        };
        let mut config = ServerConfig::clone(&listener.config);
        config.alpn_protocols = in_bytes(&stream.alpn);
        streams.insert((stream.name.clone(), *address), Arc::new(config));
      }
    }
    let mut backends = HashMap::new();
    for pool in &config.pools {
      let Some(tls) = &pool.tls else { continue };
      let before = before.and_then(|before| before.backends.get(&pool.name));
      let loaded = BackendTls::load(tls, before.map(AsRef::as_ref))
        .map_err(|error| format!("pool {}: {error}", pool.name))?;
      backends.insert(pool.name.clone(), Arc::new(loaded));
    }
    let mut next_proxies = HashMap::new();
    for proxy in &config.forward_proxies {
      let next = proxy.next.as_ref();
      let Some(tls) = next.and_then(|next| next.tls.as_ref()) else {
        continue;
      };
      let before = before.and_then(|before| before.next_proxies.get(&proxy.name));
      let loaded = BackendTls::load(tls, before.map(AsRef::as_ref))
        .map_err(|error| format!("forward proxy {}: {error}", proxy.name))?;
      next_proxies.insert(proxy.name.clone(), Arc::new(loaded));
    }
    let certificates = config
      .certificates
      .iter()
      .filter_map(|certificate| certificates.remove(&certificate.name))
      .collect();
    Ok(Self {
      all,
      streams,
      backends,
      next_proxies,
      certificates,
      ticket_keys,
      files: files
        .into_iter()
        .map(|file| (file.clone(), stamp(&file)))
        .collect(),
    })
  }

  #[must_use]
  pub fn get(&self, address: SocketAddr) -> Option<&Arc<Listener>> {
    self.all.get(&address)
  }

  /// How a stream ends TLS on one of its addresses.
  #[must_use]
  pub fn for_stream(&self, stream: &Name, address: SocketAddr) -> Option<&Arc<ServerConfig>> {
    self.streams.get(&(stream.clone(), address))
  }

  #[must_use]
  pub fn backend(&self, pool: &Name) -> Option<&Arc<BackendTls>> {
    self.backends.get(pool)
  }

  /// For the way from a forward proxy to the next one.
  #[must_use]
  pub fn next_proxy(&self, proxy: &Name) -> Option<&Arc<BackendTls>> {
    self.next_proxies.get(proxy)
  }

  /// The key of new tickets if other gateways don't know it yet, or all that this one knows.
  #[must_use]
  pub fn ticket_keys(&self, everything: bool) -> Vec<TicketKey> {
    self.ticket_keys.news(everything)
  }

  /// Another gateway has this key for its tickets.
  pub fn hear_ticket_key(&self, key: TicketKey) {
    self.ticket_keys.hear(key);
  }

  /// Whether a file is no longer the one that was read.
  #[must_use]
  pub fn have_new_files(&self) -> bool {
    self
      .files
      .iter()
      .any(|(file, before)| stamp(file) != *before)
  }

  #[must_use]
  pub fn status(&self) -> Vec<CertificateStatus> {
    let now = SystemTime::now();
    self
      .certificates
      .iter()
      .map(|one| one.status(now))
      .collect()
  }
}

/// The same on each gateway that asks the same of its clients.
fn demands(clients: Option<&ClientCertificates>) -> Result<[u8; 32], String> {
  let mut all = Vec::new();
  if let Some(clients) = clients {
    all.extend([
      1,
      u8::from(clients.required),
      u8::from(clients.verify),
      u8::from(clients.post_quantum_certificates),
    ]);
    for file in [Some(&clients.authorities), clients.revoked.as_ref()] {
      let content = file.map(|file| read(file)).transpose()?.unwrap_or_default();
      all.extend(digest::digest(&digest::SHA256, &content).as_ref());
    }
  }
  let digest = digest::digest(&digest::SHA256, &all);
  let digest = digest.as_ref().try_into();
  digest.map_err(|_| "SHA-256 doesn't have 32 bytes".to_owned())
}

fn files(config: &Config) -> Vec<PathBuf> {
  let mut files = Vec::new();
  for certificate in &config.certificates {
    files.extend([certificate.chain.clone(), certificate.key.clone()]);
    files.extend(certificate.ocsp.clone());
  }
  for tls in config.listeners.iter().filter_map(|one| one.tls.as_ref()) {
    if let Some(clients) = &tls.client_certificates {
      files.push(clients.authorities.clone());
      files.extend(clients.revoked.clone());
    }
  }
  let pools = config.pools.iter().filter_map(|pool| pool.tls.as_ref());
  let proxies = config
    .forward_proxies
    .iter()
    .filter_map(|proxy| proxy.next.as_ref()?.tls.as_ref());
  for tls in pools.chain(proxies) {
    files.extend(tls.authorities.clone());
    if let Some((certificate, key)) = &tls.client {
      files.extend([certificate.clone(), key.clone()]);
    }
  }
  files
}

pub fn stamp(file: &PathBuf) -> Option<Stamp> {
  let about = std::fs::metadata(file).ok()?;
  Some((about.modified().ok()?, about.len()))
}

impl Listener {
  fn load(
    listener: &config::Listener,
    tls: &config::Tls,
    certificates: &HashMap<Name, Arc<Certificate>>,
    ticket_keys: &Arc<Keys>,
    before: Option<&Arc<Self>>,
  ) -> Result<Self, String> {
    let chooser = Arc::new(Chooser(
      tls
        .certificates
        .iter()
        .filter_map(|name| certificates.get(name).cloned())
        .collect(),
    ));
    let verifier = tls.client_certificates.as_ref().map(verifier).transpose()?;
    let build = |min_version| {
      let builder = ServerConfig::builder_with_provider(provider(tls.post_quantum))
        .with_protocol_versions(versions(min_version))
        .map_err(|error| error.to_string())?;
      let builder = match &verifier {
        Some(verifier) => builder.with_client_cert_verifier(Arc::clone(verifier)),
        None => builder.with_no_client_auth(),
      };
      Ok::<_, String>(builder.with_cert_resolver(Arc::clone(&chooser) as Arc<_>))
    };
    let mut config = build(tls.min_version)?;
    config.alpn_protocols = if listener.http2 {
      vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
      vec![b"http/1.1".to_vec()]
    };

    let demands = demands(tls.client_certificates.as_ref())?;
    let same = |sessions: &&Sessions| sessions.tickets.demands == demands;
    let sessions = match before.map(|before| &before.sessions).filter(same) {
      Some(sessions) => sessions.clone(),
      None => Sessions {
        tickets: Arc::new(Tickets {
          keys: Arc::clone(ticket_keys),
          demands,
        }),
        once: ServerSessionMemoryCache::new(EARLY_SESSIONS),
      },
    };
    config.ticketer = Arc::clone(&sessions.tickets) as Arc<_>;
    let http3 = if listener.http3 == Http3::Off {
      None
    } else {
      let mut config = build(TlsVersion::V1_3)?;
      config.alpn_protocols = vec![b"h3".to_vec()];
      if tls.early_data {
        config.session_storage = Arc::clone(&sessions.once);
        // QUIC has its own limit, so here it is this or nothing (RFC 9001, section 4.6.1).
        config.max_early_data_size = u32::MAX;
      } else {
        config.ticketer = Arc::clone(&sessions.tickets) as Arc<_>;
      }
      Some(Arc::new(config))
    };
    Ok(Self {
      config: Arc::new(config),
      http3,
      counts: before
        .map(|before| Arc::clone(&before.counts))
        .unwrap_or_default(),
      chooser,
      sessions,
    })
  }

  /// Whether both let in the same clients. If not, whoever came in by one has to ask again.
  #[must_use]
  pub fn has_demands_of(&self, other: &Self) -> bool {
    self.sessions.tickets.demands == other.sessions.tickets.demands
  }

  /// The certificates that a client may have got who asked for `host`.
  #[must_use]
  pub fn certificates(&self, host: Option<&str>) -> Vec<Arc<Certificate>> {
    self.chooser.candidates(host).cloned().collect()
  }
}

fn verifier(clients: &ClientCertificates) -> Result<Arc<dyn ClientCertVerifier>, String> {
  let mut authorities = RootCertStore::empty();
  for authority in read_chain(&clients.authorities)? {
    authorities
      .add(authority)
      .map_err(|error| wrong(&clients.authorities, &error))?;
  }
  let mut provider = default_provider();
  if clients.post_quantum_certificates {
    provider = believing_only_post_quantum(&provider);
  }
  let mut builder =
    WebPkiClientVerifier::builder_with_provider(Arc::new(authorities), Arc::new(provider));
  if let Some(path) = &clients.revoked {
    let lists = CertificateRevocationListDer::pem_slice_iter(&read(path)?)
      .collect::<Result<Vec<_>, _>>()
      .map_err(|error| wrong(path, &error))?;
    if lists.is_empty() {
      return Err(wrong(path, &"no revocation list in PEM"));
    }
    builder = builder
      .with_crls(lists)
      .allow_unknown_revocation_status()
      .enforce_revocation_expiration();
  }
  if !clients.required {
    builder = builder.allow_unauthenticated();
  }
  let checks = builder.build().map_err(|error| error.to_string())?;
  if clients.verify {
    Ok(checks)
  } else {
    Ok(Arc::new(AnyClient(checks)))
  }
}

/// For `verify = false`: whoever gets the request has to look at the certificate. That its client
/// has the key for it is still certain.
#[derive(Debug)]
struct AnyClient(Arc<dyn ClientCertVerifier>);

impl ClientCertVerifier for AnyClient {
  fn client_auth_mandatory(&self) -> bool {
    self.0.client_auth_mandatory()
  }

  /// None: a client that has another certificate shows it too.
  fn root_hint_subjects(&self) -> &[DistinguishedName] {
    &[]
  }

  fn verify_client_cert(
    &self,
    _: &CertificateDer<'_>,
    _: &[CertificateDer<'_>],
    _: UnixTime,
  ) -> Result<ClientCertVerified, Error> {
    Ok(ClientCertVerified::assertion())
  }

  fn verify_tls12_signature(
    &self,
    message: &[u8],
    certificate: &CertificateDer<'_>,
    signed: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    self.0.verify_tls12_signature(message, certificate, signed)
  }

  fn verify_tls13_signature(
    &self,
    message: &[u8],
    certificate: &CertificateDer<'_>,
    signed: &DigitallySignedStruct,
  ) -> Result<HandshakeSignatureValid, Error> {
    self.0.verify_tls13_signature(message, certificate, signed)
  }

  fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
    self.0.supported_verify_schemes()
  }
}

/// Chooses by the host that the client asks for, and by what the client can check.
#[derive(Debug)]
struct Chooser(Vec<Arc<Certificate>>);

impl Chooser {
  /// Those that fit this host best, or else those for the host of the first one.
  fn candidates(&self, host: Option<&str>) -> impl Iterator<Item = &Arc<Certificate>> {
    let host = host.map(str::to_ascii_lowercase);
    let best = host.and_then(|host| {
      let best = self.0.iter().filter_map(|one| one.fits(&host)).max()?;
      Some((host, best))
    });
    let first = self.0.first();
    self.0.iter().filter(move |one| match &best {
      Some((host, best)) => one.fits(host) == Some(*best),
      None => first.is_some_and(|first| one.has_hosts_of(first)),
    })
  }

  /// A post-quantum certificate for clients that can check it, another one for everybody else.
  fn choose(&self, host: Option<&str>, schemes: &[SignatureScheme]) -> Option<&Arc<Certificate>> {
    let usable = |one: &&Arc<Certificate>| one.key.key.choose_scheme(schemes).is_some();
    self
      .candidates(host)
      .filter(usable)
      .min_by_key(|one| !one.is_post_quantum())
  }
}

impl ResolvesServerCert for Chooser {
  fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
    let certificate = self.choose(hello.server_name(), hello.signature_schemes())?;
    Some(Arc::clone(&certificate.key))
  }
}

#[cfg(test)]
pub mod testing {
  use std::fs;
  use std::path::PathBuf;
  use std::sync::Arc;

  use limentin_config::Config;
  use rcgen::{CertificateParams, KeyPair, date_time_ymd};

  use super::{Listener, Tls};

  /// A folder with certificates, gone at the end of a test.
  pub struct Files(pub PathBuf);

  impl Files {
    pub fn new(test: &str) -> Self {
      let folder = std::env::temp_dir().join(format!("limentin-tls-{}-{test}", std::process::id()));
      fs::create_dir_all(&folder).expect("a folder");
      Self(folder)
    }

    /// `a` for a.com and `b` for everything under b.com, as [`config`] wants them.
    pub fn pair(test: &str) -> Self {
      let files = Self::new(test);
      files.certificate("a", &["a.com"]);
      files.certificate("b", &["*.b.com"]);
      files
    }

    pub fn certificate(&self, name: &str, hosts: &[&str]) -> limentin_config::Certificate {
      let hosts: Vec<String> = hosts.iter().map(|&host| host.to_owned()).collect();
      let mut params = CertificateParams::new(hosts).expect("parameters");
      params.not_after = date_time_ymd(2090, 1, 1);
      let key = KeyPair::generate().expect("a key");
      let certificate = params.self_signed(&key).expect("a certificate");
      let file = |end: &str, text: String| {
        let path = self.0.join(format!("{name}.{end}"));
        fs::write(&path, text).expect("a file");
        path
      };
      limentin_config::Certificate {
        name: limentin_base::Name::try_from(name).expect("a name"),
        chain: file("pem", certificate.pem()),
        key: file("key", key.serialize_pem()),
        ocsp: None,
        automatic: Vec::new(),
        serve: Vec::new(),
      }
    }
  }

  pub fn config(files: &Files, tls: &str) -> Config {
    let folder = files.0.display();
    let text = format!(
      r#"
      [[certificates]]
      name = "a"
      certificate = "{folder}/a.pem"
      key = "{folder}/a.key"
      [[certificates]]
      name = "b"
      certificate = "{folder}/b.pem"
      key = "{folder}/b.key"
      [[listeners]]
      address = "127.0.0.1:443"
      tls = {{ certificates = ["a", "b"] {tls} }}
      [[virtual_servers]]
      name = "v"
      listen = "127.0.0.1:443"
      routes = [{{ path = "/", pool = "p" }}]
      [[pools]]
      name = "p"
      servers = ["127.0.0.1:1"]
      "#
    );
    Config::parse(&text).expect("a config")
  }

  pub fn only(listeners: &Tls) -> &Arc<Listener> {
    let address = "127.0.0.1:443".parse().expect("an address");
    listeners.get(address).expect("a listener")
  }

  impl Drop for Files {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }
}

#[cfg(test)]
mod tests {
  use limentin_config::HostPattern;

  use super::testing::{Files, config, only};
  use super::*;

  #[test]
  fn chooses_by_host_or_takes_the_first() {
    let files = Files::pair("choose");
    let all = Tls::load(&config(&files, ""), None).expect("listeners");
    for (host, name) in [
      (Some("a.com"), "a"),
      (Some("X.b.com"), "b"),
      (Some("c.com"), "a"),
      (None, "a"),
    ] {
      let certificates = only(&all).certificates(host);
      let names: Vec<_> = certificates
        .iter()
        .map(|one| one.status(SystemTime::now()).name)
        .collect();
      assert_eq!(names, [name], "{host:?}");
    }
  }

  #[test]
  fn the_config_can_say_who_gets_a_certificate() {
    let files = Files::pair("serve");
    let choose = |host: Option<&str>, serve: [&str; 2]| {
      let mut config = config(&files, "");
      for (certificate, serve) in config.certificates.iter_mut().zip(serve) {
        certificate.serve = match serve {
          "*" => vec![None],
          below if below.starts_with('.') => vec![Some(HostPattern::Below(below.to_owned()))],
          exact => vec![Some(HostPattern::Exact(exact.to_owned()))],
        };
      }
      let all = Tls::load(&config, None).expect("listeners");
      let chosen = only(&all).certificates(host);
      let names = chosen.iter().map(|one| one.status(SystemTime::now()).name);
      names.collect::<Vec<_>>()
    };
    assert_eq!(choose(Some("x.y.test"), ["*", ".test"]), ["b"]);
    assert_eq!(choose(Some("x.y.test"), [".y.test", ".test"]), ["a"]);
    assert_eq!(choose(Some("x.y.test"), [".y.test", "x.y.test"]), ["b"]);
    // What it says itself doesn't count any more.
    assert_eq!(choose(Some("a.com"), ["x.test", "*"]), ["b"]);
    assert_eq!(choose(None, ["x.test", "*"]), ["a"]);
  }

  #[test]
  fn notices_a_new_file_and_keeps_the_sessions() {
    let files = Files::pair("new");
    let config = config(&files, "");
    let first = Tls::load(&config, None).expect("listeners");
    assert!(!first.have_new_files());
    std::thread::sleep(std::time::Duration::from_millis(20));
    files.certificate("a", &["new.com"]);
    assert!(first.have_new_files());
    let second = Tls::load(&config, Some(&first)).expect("listeners");
    assert!(
      only(&second)
        .certificates(None)
        .first()
        .expect("one")
        .covers("new.com")
    );
    let ticket = only(&first).config.ticketer.encrypt(b"session");
    let ticket = ticket.expect("a ticket");
    assert!(only(&second).config.ticketer.decrypt(&ticket).is_some());
  }

  #[test]
  fn other_demands_on_clients_end_the_old_sessions() {
    let files = Files::pair("demands");
    let first = Tls::load(&config(&files, ""), None).expect("listeners");
    let clients = format!(
      ", client_certificates = {{ authorities = \"{}/a.pem\" }}",
      files.0.display()
    );
    let second = Tls::load(&config(&files, &clients), Some(&first)).expect("listeners");
    let ticket = only(&first).config.ticketer.encrypt(b"session");
    let ticket = ticket.expect("a ticket");
    assert!(only(&first).config.ticketer.decrypt(&ticket).is_some());
    assert!(only(&second).config.ticketer.decrypt(&ticket).is_none());
  }

  #[test]
  fn says_which_file_is_missing() {
    let files = Files::pair("missing");
    std::fs::remove_file(files.0.join("b.key")).expect("a file");
    let error = Tls::load(&config(&files, ""), None).err().expect("one");
    assert!(error.contains("b.key"), "{error}");
  }
}
