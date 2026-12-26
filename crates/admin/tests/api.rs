//! The config API over its real socket.
#![cfg(test)]

mod tests {
  use std::fs;
  use std::os::unix::fs::PermissionsExt;
  use std::path::{Path, PathBuf};
  use std::sync::Arc;

  use http::Method;
  use limentin_admin::{Admin, call, open};

  const TEXT: &str = r#"# The shop.
[[virtual_servers]]
name = "shop"
listen = "127.0.0.1:0"
routes = [{ path = "/", pool = "web" }]

[[pools]]
name = "web"
servers = ["127.0.0.1:1", "127.0.0.1:2"]
"#;

  struct Folder(PathBuf);

  impl Folder {
    fn new(name: &str) -> Self {
      let folder = std::env::temp_dir().join(format!("limentin-{}-{name}", std::process::id()));
      fs::create_dir_all(&folder).expect("a folder");
      fs::write(folder.join("config.toml"), TEXT).expect("a file");
      Self(folder)
    }
    fn file(&self) -> PathBuf {
      self.0.join("config.toml")
    }
    fn socket(&self) -> PathBuf {
      self.0.join("api")
    }
  }

  impl Drop for Folder {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  async fn start(folder: &Folder) -> Arc<Admin> {
    Admin::start(folder.file(), "one").await.expect("a gateway")
  }

  async fn ask(socket: &Path, method: &str, path: &str, body: &str) -> Result<String, String> {
    let method = Method::from_bytes(method.as_bytes()).expect("a method");
    call(socket, method, path, body.to_owned()).await
  }

  #[tokio::test]
  async fn changes_a_server_goes_back_and_saves() {
    let folder = Folder::new("change");
    let socket = folder.socket();
    let _api = open(start(&folder).await, &socket).await.expect("an API");
    let mode = fs::metadata(&socket)
      .expect("a socket")
      .permissions()
      .mode();
    assert_eq!(mode & 0o777, 0o600);

    let server = "/pools/web/servers/127.0.0.1:1";
    let done = ask(&socket, "PATCH", server, r#"{"state":"drain"}"#).await;
    let done: serde_json::Value = serde_json::from_str(&done.expect("an answer")).expect("JSON");
    assert_eq!(done, serde_json::json!({"notes": [], "version": 2}));
    let status = ask(&socket, "GET", "/status?format=text", "")
      .await
      .expect("one");
    assert!(
      status.starts_with("config 2\n") && status.contains("drain"),
      "{status}"
    );
    assert_eq!(fs::read_to_string(folder.file()).expect("a file"), TEXT);

    let new = r#"{"address":"127.0.0.1:3","weight":4}"#;
    ask(&socket, "POST", "/pools/web/servers", new)
      .await
      .expect("a change");
    ask(&socket, "DELETE", server, "").await.expect("a change");
    ask(&socket, "POST", "/config/save", "")
      .await
      .expect("a file");
    let saved = fs::read_to_string(folder.file()).expect("a file");
    assert!(
      saved.starts_with("# The shop.\n") && saved.contains("weight = 4"),
      "{saved}"
    );
    assert!(!saved.contains("127.0.0.1:1\""), "{saved}");

    ask(&socket, "POST", "/history/1", "")
      .await
      .expect("a change");
    let now = ask(&socket, "GET", "/config", "").await.expect("a config");
    assert_eq!(now, TEXT.trim_end());
    let history = ask(&socket, "GET", "/history", "").await.expect("a list");
    assert!(history.contains(r#""version":5"#), "{history}");
  }

  #[tokio::test]
  async fn a_wrong_config_changes_nothing() {
    let folder = Folder::new("wrong");
    let socket = folder.socket();
    let admin = start(&folder).await;
    let _api = open(Arc::clone(&admin), &socket).await.expect("an API");
    let wrong = TEXT.replace("pool = \"web\"", "pool = \"wbe\"");
    for (method, path) in [("PUT", "/config"), ("POST", "/config/check")] {
      let error = ask(&socket, method, path, &wrong).await.expect_err("wrong");
      assert!(error.contains("wbe"), "{error}");
    }
    fs::write(folder.file(), &wrong).expect("a file");
    assert!(ask(&socket, "POST", "/config/reload", "").await.is_err());
    assert!(
      ask(&socket, "PATCH", "/pools/web/servers/x:1", "{}")
        .await
        .is_err()
    );
    assert!(ask(&socket, "GET", "/history/9", "").await.is_err());
    let now = ask(&socket, "GET", "/config", "").await.expect("a config");
    assert_eq!(now, TEXT.trim_end());
  }

  #[tokio::test]
  async fn a_purge_says_what_it_did_and_needs_a_cache() {
    let folder = Folder::new("purge");
    let text = format!("[[caches]]\nname = \"pages\"\n\n{TEXT}");
    fs::write(folder.file(), text).expect("a file");
    let admin = start(&folder).await;
    let socket = folder.socket();
    let _api = open(admin, &socket).await.expect("an API");
    for body in [
      r#"{"all": true}"#,
      r#"{"address": "http://shop.test/a"}"#,
      r#"{"prefix": "http://shop.test/"}"#,
      r#"{"tag": "news"}"#,
    ] {
      let purged = ask(&socket, "POST", "/caches/pages/purge", body).await;
      let purged = purged.expect("a purge");
      assert!(purged.contains(r#""purged":0"#), "{body}: {purged}");
      let wrong = ask(&socket, "POST", "/caches/other/purge", body).await;
      assert!(wrong.expect_err("no such cache").contains("other"));
    }
    for body in [r#"{"all": false}"#, "{}", r#"{"everything": true}"#] {
      let wrong = ask(&socket, "POST", "/caches/pages/purge", body).await;
      assert!(wrong.is_err(), "{body}");
    }
  }

  #[tokio::test]
  async fn two_gateways_never_share_a_socket() {
    let folder = Folder::new("two");
    let socket = folder.socket();
    let admin = start(&folder).await;
    fs::write(&socket, "mine").expect("a file");
    assert!(open(Arc::clone(&admin), &socket).await.is_err());
    fs::remove_file(&socket).expect("gone");
    let first = open(Arc::clone(&admin), &socket).await.expect("an API");
    assert!(open(Arc::clone(&admin), &socket).await.is_err());
    drop(first);
    assert!(!socket.exists());
    // One that was killed left its socket.
    drop(std::os::unix::net::UnixListener::bind(&socket).expect("a socket"));
    assert!(open(admin, &socket).await.is_ok());
  }
}
