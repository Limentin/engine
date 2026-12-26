//! Certificates that a quantum computer can't fake, between gateways that prove themselves to each
//! other. The authorities are made with our own command.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::net::SocketAddr;
  use std::path::PathBuf;
  use std::sync::Arc;

  use limentin_authority::{Kind, create, revoke, sign};
  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};

  /// A folder with two authorities: `new` signs with ML-DSA and `old` with ECDSA.
  struct Files(PathBuf);

  impl Files {
    fn new(test: &str) -> Self {
      let folder =
        std::env::temp_dir().join(format!("limentin-quantum-{}-{test}", std::process::id()));
      let _ = fs::remove_dir_all(&folder);
      create(&folder.join("new"), Kind::PostQuantum).expect("an authority");
      create(&folder.join("old"), Kind::Classic).expect("an authority");
      for authority in ["new", "old"] {
        sign(&folder.join(authority), "shop", &["shop.test"]).expect("a certificate");
        sign(&folder.join(authority), "me", &["me.test"]).expect("a certificate");
      }
      Self(folder)
    }

    /// `DIR` in the text stands for the folder.
    async fn gateway(&self, text: &str) -> (Arc<Gateway>, SocketAddr) {
      let text = text.replace("DIR", &self.0.display().to_string());
      let gateway = Gateway::start(Config::parse(&text).expect("a config"))
        .await
        .expect("a gateway");
      let address = gateway.addresses().await[0];
      (gateway, address)
    }

    /// Speaks TLS as shop.test, with both certificates.
    async fn shop(&self, clients: &str) -> (Arc<Gateway>, SocketAddr) {
      let backend = backend().await;
      let text = format!(
        r#"
        [[certificates]]
        name = "old"
        certificate = "DIR/old/shop.pem"
        key = "DIR/old/shop.key"
        [[certificates]]
        name = "new"
        certificate = "DIR/new/shop.pem"
        key = "DIR/new/shop.key"
        [[listeners]]
        address = "127.0.0.1:0"
        tls = {{ certificates = ["old", "new"] {clients} }}
        [[virtual_servers]]
        name = "v"
        listen = "127.0.0.1:0"
        routes = [{{ path = "/", pool = "p" }}]
        [[pools]]
        name = "p"
        servers = ["{backend}"]
        "#
      );
      self.gateway(&text).await
    }

    /// The status that a client gets through a gateway that speaks TLS to `next`.
    async fn ask_through(&self, next: SocketAddr, tls: &str) -> String {
      let (_gateway, address) = self.gateway(&asking(next, tls)).await;
      get(address).await
    }
  }

  /// A gateway that speaks TLS to `next`.
  fn asking(next: SocketAddr, tls: &str) -> String {
    format!(
      r#"
      [[virtual_servers]]
      name = "v"
      listen = "127.0.0.1:0"
      routes = [{{ path = "/", pool = "p" }}]
      [[pools]]
      name = "p"
      servers = ["{next}"]
      tls = {{ name = "shop.test", {tls} }}
      "#
    )
  }

  async fn get(address: SocketAddr) -> String {
    let mut stream = TcpStream::connect(address).await.expect("a connection");
    let ask = b"GET / HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n";
    stream.write_all(ask).await.expect("a write");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.expect("an answer");
    answer.get(9..12).expect("a status").to_owned()
  }

  impl Drop for Files {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  async fn backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("an address");
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = listener.accept().await {
        let mut head = [0; 4096];
        let _ = stream.read(&mut head).await;
        let answer = b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 0\r\n\r\n";
        let _ = stream.write_all(answer).await;
      }
    });
    address
  }

  #[tokio::test]
  async fn one_host_serves_clients_with_and_without_post_quantum_certificates() {
    let files = Files::new("two");
    let (shop, address) = files.shop("").await;
    let kinds: Vec<_> = shop
      .status()
      .certificates
      .iter()
      .map(|one| (one.key.clone(), one.post_quantum))
      .collect();
    assert_eq!(
      kinds,
      [("P-256".to_owned(), false), ("ML-DSA-65".to_owned(), true)]
    );
    // Whoever can check ML-DSA gets that one, although it is listed last.
    let new = r#"authorities = "DIR/new/authority.pem""#;
    assert_eq!(files.ask_through(address, new).await, "200");
    let old = r#"authorities = "DIR/old/authority.pem""#;
    assert_eq!(files.ask_through(address, old).await, "502");
  }

  #[tokio::test]
  async fn a_client_without_ml_dsa_gets_the_classic_certificate() {
    let files = Files::new("classic");
    let (_shop, address) = files.shop("").await;
    let mut roots = rustls::RootCertStore::empty();
    let pem = fs::read(files.0.join("old/authority.pem")).expect("a file");
    let authority = rustls::pki_types::pem::PemObject::from_pem_slice(&pem).expect("PEM");
    roots.add(authority).expect("an authority");
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let mapping: Vec<_> = provider
      .signature_verification_algorithms
      .mapping
      .iter()
      .filter(|(scheme, _)| !format!("{scheme:?}").starts_with("ML_DSA"))
      .copied()
      .collect();
    provider.signature_verification_algorithms.mapping = Vec::leak(mapping);
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
      .with_safe_default_protocol_versions()
      .expect("versions")
      .with_root_certificates(roots)
      .with_no_client_auth();
    let stream = TcpStream::connect(address).await.expect("a connection");
    let name = "shop.test".try_into().expect("a name");
    tokio_rustls::TlsConnector::from(Arc::new(config))
      .connect(name, stream)
      .await
      .expect("the classic certificate");
  }

  #[tokio::test]
  async fn both_sides_can_insist_on_post_quantum_certificates() {
    let files = Files::new("insist");
    let clients = |authority: &str| {
      format!(
        r#", min_version = "1.3", client_certificates = {{ authorities = "DIR/{authority}/authority.pem", revoked = "DIR/{authority}/revoked.pem", post_quantum_certificates = true }}"#
      )
    };
    let (shop, address) = files.shop(&clients("new")).await;
    let ask = |server: &str, me: &str| {
      format!(
        r#"authorities = "DIR/{server}/authority.pem", post_quantum_certificates = true, certificate = "DIR/{me}/me.pem", key = "DIR/{me}/me.key""#
      )
    };
    assert_eq!(files.ask_through(address, &ask("new", "new")).await, "200");
    assert_eq!(files.ask_through(address, &ask("new", "old")).await, "502");
    assert_eq!(files.ask_through(address, &ask("old", "new")).await, "502");
    revoke(&files.0.join("new"), "me").expect("a list");
    shop.apply(shop.config()).await.expect("the new list");
    assert_eq!(files.ask_through(address, &ask("new", "new")).await, "502");

    // Also a client that was already in.
    sign(&files.0.join("new"), "me", &["me.test"]).expect("a certificate");
    let (_inner, before) = files.gateway(&asking(address, &ask("new", "new"))).await;
    assert_eq!(get(before).await, "200");
    revoke(&files.0.join("new"), "me").expect("a list");
    shop.apply(shop.config()).await.expect("the new list");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(get(before).await, "502");

    // The right authority, but its signatures can be faked one day.
    let (_shop, address) = files.shop(&clients("old")).await;
    let old = r#"authorities = "DIR/new/authority.pem", certificate = "DIR/old/me.pem", key = "DIR/old/me.key""#;
    assert_eq!(files.ask_through(address, old).await, "502");
    let trusting = clients("old").replace(", post_quantum_certificates = true", "");
    let (_shop, address) = files.shop(&trusting).await;
    assert_eq!(files.ask_through(address, old).await, "200");
  }
}
