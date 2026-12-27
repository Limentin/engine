//! Routes by regular expression, jumps between routes, and servers for scripts behind a Unix
//! socket, as sites with PHP need them.
#![cfg(test)]

mod tests {
  use std::collections::BTreeMap;
  use std::net::SocketAddr;
  use std::path::{Path, PathBuf};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use limentin_config::Config;
  use limentin_proxy::Gateway;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpStream, UnixListener, UnixStream};
  use tokio::time::{sleep, timeout};

  /// A folder with a small site, and the socket of a server for its scripts.
  struct Site(PathBuf);

  impl Drop for Site {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  fn site(name: &str) -> Site {
    // The path of a socket has to be short.
    let folder = std::env::temp_dir().join(format!("lim-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(folder.join("site/admin")).expect("a folder");
    for (file, text) in [
      ("index.php", "secret"),
      ("info.php", "secret"),
      ("admin/index.php", "secret"),
      ("a.css", "style"),
      ("page.html", "page"),
    ] {
      std::fs::write(folder.join("site").join(file), text).expect("a file");
    }
    let socket = UnixListener::bind(folder.join("s")).expect("a socket");
    tokio::spawn(async move {
      while let Ok((stream, _)) = socket.accept().await {
        tokio::spawn(async move { run_script(&mut { stream }).await });
      }
    });
    Site(folder)
  }

  fn read_pair(bytes: &[u8]) -> Option<(String, String, usize)> {
    let mut at = 0;
    let mut length = || {
      let first = *bytes.get(at)?;
      at += 1;
      if first < 128 {
        return Some(usize::from(first));
      }
      let rest = bytes.get(at..at + 3)?;
      at += 3;
      Some(
        usize::from(first & 127) << 24
          | usize::from(rest[0]) << 16
          | usize::from(rest[1]) << 8
          | usize::from(rest[2]),
      )
    };
    let (name, value) = (length()?, length()?);
    let text =
      |from: usize, to: usize| Some(String::from_utf8_lossy(bytes.get(from..to)?).into_owned());
    Some((
      text(at, at + name)?,
      text(at + name, at + name + value)?,
      at + name + value,
    ))
  }

  /// Speaks FastCGI. The answer says what the script got.
  async fn run_script(stream: &mut UnixStream) -> Option<()> {
    let (mut params, mut body) = (Vec::new(), Vec::new());
    loop {
      let mut head = [0; 8];
      stream.read_exact(&mut head).await.ok()?;
      let length = usize::from(u16::from_be_bytes([head[4], head[5]]));
      let mut content = vec![0; length + usize::from(head[6])];
      stream.read_exact(&mut content).await.ok()?;
      content.truncate(length);
      match head[1] {
        4 => params.extend(content),
        5 if content.is_empty() => break,
        5 => body.extend(content),
        _ => {}
      }
    }
    let mut known = BTreeMap::new();
    let mut rest = params.as_slice();
    while let Some((name, value, length)) = read_pair(rest) {
      known.insert(name, value);
      rest = &rest[length..];
    }
    let get = |name: &str| known.get(name).map_or("-", String::as_str);
    let script = get("SCRIPT_FILENAME")
      .rsplit("/site/")
      .next()
      .unwrap_or("-");
    let said = format!(
      "{script} {} {} {}",
      get("REQUEST_URI"),
      get("QUERY_STRING"),
      String::from_utf8_lossy(&body)
    );
    let more = match get("QUERY_STRING").split_once('=') {
      Some(("file", file)) => format!("Status: 200\r\nX-File: {file}\r\nSet-Cookie: a=1"),
      Some(("status", status)) => format!("Status: {status}"),
      _ => "Status: 200 OK".to_owned(),
    };
    let head = format!("{more}\r\nContent-Type: text/plain\r\nContent-Length: ");
    let text = format!("{head}{}\r\n\r\n{said}", said.len());
    let length = u16::try_from(text.len()).ok()?.to_be_bytes();
    let mut answer = vec![1, 6, 0, 1, length[0], length[1], 0, 0];
    answer.extend(text.as_bytes());
    answer.extend([1, 6, 0, 1, 0, 0, 0, 0]);
    answer.extend([1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    stream.write_all(&answer).await.ok()
  }

  async fn start(site: &Path, server: &str, routes: &str) -> (Arc<Gateway>, SocketAddr) {
    let folder = site.join("site");
    let text = format!(
      r#"
      [[virtual_servers]]
      name = "web"
      listen = "127.0.0.1:0"
      rules = [{server}]
      routes = [{}]
      [[pools]]
      name = "php"
      servers = ["unix:{}"]
      [pools.fastcgi]
      folder = {folder:?}
      [[pools]]
      name = "kept"
      servers = ["unix:{}"]
      [pools.fastcgi]
      folder = {folder:?}
      keep = 2
      [[pools]]
      name = "open"
      servers = ["unix:{}"]
      [pools.fastcgi]
      folder = {folder:?}
      any_path = true
      [[pools]]
      name = "dead"
      servers = ["127.0.0.1:1"]
      "#,
      routes.replace("SITE", &folder.display().to_string()),
      site.join("s").display(),
      site.join("kept").display(),
      site.join("s").display()
    );
    let config = Config::parse(&text).expect("a config");
    let gateway = Gateway::start(config).await.expect("a gateway");
    let address = gateway.addresses().await[0];
    (gateway, address)
  }

  async fn ask(address: SocketAddr, head: &str, body: &str) -> String {
    let mut stream = TcpStream::connect(address).await.expect("a gateway");
    let request = format!(
      "{head} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
      body.len()
    );
    stream.write_all(request.as_bytes()).await.expect("sent");
    let mut answer = Vec::new();
    let read = timeout(Duration::from_secs(5), stream.read_to_end(&mut answer));
    let _ = read.await.expect("an end");
    String::from_utf8_lossy(&answer).into_owned()
  }

  /// The status, and the body.
  async fn short(address: SocketAddr, head: &str, body: &str) -> (String, String) {
    let answer = ask(address, head, body).await;
    let status = answer.split(' ').nth(1).unwrap_or("").to_owned();
    let body = answer.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    (status, body.trim().to_owned())
  }

  fn ok(text: &str) -> (String, String) {
    ("200".to_owned(), text.to_owned())
  }

  /// As most sites with PHP want it.
  const PHP_SITE: &str = r#"
    { path = "/", files = { folder = "SITE", index = ["index.php", "index.html"], endings = [".html"], otherwise = "/index.php${with_query}" }, rules = [{ answer_headers = { set = { x-from = "files" } } }] },
    { matches = '\.php$', pool = "php", rules = [{ answer_headers = { set = { x-by = "php" } } }] },
    { matches = '^/(private|\.git)', rules = [{ answer = { status = 403, text = "no" } }] }
  "#;

  #[tokio::test]
  async fn a_script_that_dies_gets_no_second_post() {
    let site = site("dies");
    let socket = UnixListener::bind(site.0.join("kept")).expect("a socket");
    let count = Arc::new(AtomicUsize::new(0));
    let visits = Arc::clone(&count);
    tokio::spawn(async move {
      while let Ok((mut stream, _)) = socket.accept().await {
        let is_ill = visits.fetch_add(1, Ordering::Relaxed) >= 3;
        tokio::spawn(async move {
          if !is_ill {
            run_script(&mut stream).await;
          }
          // It dies in the middle of the next request.
          let _ = stream.read_exact(&mut [0; 8]).await;
        });
      }
    });
    let route = r#"{ path = "/", pool = "kept" }"#;
    let (_gateway, web) = start(&site.0, "", route).await;
    for (method, status, connections) in [
      ("GET", "200", 1),
      ("GET", "200", 2),
      // Not over the old connection, where nobody could tell what became of it.
      ("POST", "200", 3),
      ("POST", "502", 4),
    ] {
      let answer = short(web, &format!("{method} /info.php"), "").await;
      assert_eq!(answer.0, status, "{method}");
      assert_eq!(count.load(Ordering::Relaxed), connections, "{method}");
      // The connection comes back a moment after the last piece.
      sleep(Duration::from_millis(50)).await;
    }
  }

  #[tokio::test]
  async fn a_site_with_php_gets_its_files_scripts_and_front_controller() {
    let site = site("php");
    let (_gateway, web) = start(&site.0, "", PHP_SITE).await;
    let get = async |path: &str| short(web, &format!("GET {path}"), "").await;
    assert_eq!(get("/a.css").await, ok("style"));
    assert_eq!(get("/page").await, ok("page"));
    assert_eq!(get("/info.php?a=1").await, ok("info.php /info.php?a=1 a=1"));
    // The front controller learns what the client asked for.
    assert_eq!(get("/shop/7?a=1").await, ok("index.php /shop/7?a=1 a=1"));
    assert_eq!(get("/?b").await, ok("index.php /?b b"));
    assert_eq!(get("/admin/?c").await, ok("admin/index.php /admin/?c c"));
    assert_eq!(get("/private/x").await.0, "403");
    let post = short(web, "POST /shop", "x=1").await;
    assert_eq!(post, ok("index.php /shop  x=1"));
    assert_eq!(short(web, "POST /a.css", "x=1").await.0, "405");
    assert!(
      ask(web, "GET /admin", "")
        .await
        .contains("location: /admin/")
    );
    // The last route decides about the answer.
    let answer = ask(web, "GET /shop", "").await;
    assert!(
      answer.contains("x-by: php") && !answer.contains("x-from"),
      "{answer}"
    );
    assert!(ask(web, "GET /a.css", "").await.contains("x-from: files"));
  }

  #[tokio::test]
  async fn an_upload_does_not_run_as_a_script() {
    let site = site("uploads");
    std::fs::write(site.0.join("site/upload"), "<?php evil").expect("a file");
    std::fs::write(site.0.join("site/x.jpg"), "<?php evil").expect("a file");
    let (_gateway, web) = start(&site.0, "", PHP_SITE).await;
    let route = r#"{ path = "/", pool = "open" }"#;
    let (_other, open) = start(&site.0, "", route).await;
    for path in ["/x.jpg/a.php", "/upload/a.php"] {
      let get = format!("GET {path}");
      assert_eq!(short(web, &get, "").await.0, "404", "{path}");
      let script = path.trim_start_matches('/');
      let said = format!("{script} {path}");
      assert_eq!(short(open, &get, "").await, ok(&said), "with any_path");
    }
    assert_eq!(short(web, "GET /info.php/a", "").await.0, "200");
  }

  #[tokio::test]
  async fn nobody_gets_the_source_of_a_script() {
    let site = site("source");
    let route = "{ path = '/', files = { folder = 'SITE', index = 'index.php' } }";
    let (_gateway, web) = start(&site.0, "", route).await;
    for path in ["/info.php", "/", "/admin/", "/index.php", "/info.php/"] {
      let (status, body) = short(web, &format!("GET {path}"), "").await;
      assert!(
        status == "404" && !body.contains("secret"),
        "{path}: {status}"
      );
    }
    let hidden = route.replace("folder", "hidden = true, folder");
    let (_gateway, web) = start(&site.0, "", &hidden).await;
    assert_eq!(short(web, "GET /info.php", "").await, ok("secret"));
  }

  #[tokio::test]
  async fn rules_send_requests_to_other_routes() {
    let site = site("jumps");
    let routes = r#"
      { path = "/", rules = [
        { when = 'path ~ "^/old/(.*)"', go_to = "/new/${1}" },
        { when = 'query.php == "1"', go_to = "script" },
        { answer = { text = "start ${path}${with_query}${and_query}" } },
      ] },
      { path = "/new", rules = [{ answer = { text = "new ${path} ${query} was ${sent_target}" } }] },
      { name = "script", rules = [{ rewrite = "/info.php" }], pool = "php" },
      { path = "/round", rules = [{ go_to = "/round" }] },
      { path = "/gone", rules = [{ refuse = true }] },
    "#;
    let server = r#"{ when = 'header.x-a == "1"', go_to = "script" }"#;
    let (_gateway, web) = start(&site.0, server, routes).await;
    let get = async |path: &str| short(web, &format!("GET {path}"), "").await;
    assert_eq!(get("/a?b").await, ok("start /a?b&b"));
    assert_eq!(get("/a?").await, ok("start /a"));
    assert_eq!(get("/old/x?a=1").await, ok("new /new/x a=1 was /old/x?a=1"));
    assert_eq!(get("/a?php=1").await, ok("info.php /a?php=1 php=1"));
    let by_server = short(web, "GET /new HTTP/1.1\r\nX-A: 1\r\nX-Rest:", "").await;
    assert_eq!(by_server, ok("info.php /new"));
    assert_eq!(get("/round").await.0, "500");
    assert_eq!(ask(web, "GET /gone", "").await, "", "not a word");
  }

  #[tokio::test]
  async fn answers_send_requests_to_routes_that_clients_cant_ask_for() {
    let site = site("inside");
    let routes = r#"
      { path = "/", pool = "php", rules = [
        { when = "answer.x-file", go_to = "${answer.x-file}" },
        { when = "status == 502", go_to = "sorry" },
        { when = "status == 404", go_to = "/info.php?status=404" },
      ] },
      { path = "/inside", internal = true, files = { folder = "SITE" }, strip_prefix = true },
      { path = "/by-rule", rules = [{ go_to = "/inside/a.css" }] },
      { path = "/dead", pool = "dead", rules = [{ when = "status == 502", go_to = "sorry" }] },
      { name = "sorry", rules = [{ answer = { text = "sorry" } }] },
    "#;
    let (_gateway, web) = start(&site.0, "", routes).await;
    let get = async |path: &str| short(web, &format!("GET {path}"), "").await;
    assert_eq!(get("/inside/a.css").await.0, "404", "from outside");
    assert_eq!(get("/by-rule").await, ok("style"));
    let answer = ask(web, "POST /info.php?file=/inside/a.css", "x=1").await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("\r\n\r\nstyle"), "{answer}");
    for line in [
      "content-type: text/plain\r\n",
      "set-cookie: a=1\r\n",
      "etag: ",
    ] {
      assert!(answer.contains(line), "{line} is not in {answer}");
    }
    assert!(!answer.contains("x-file"), "{answer}");
    let answer = ask(web, "GET /info.php?file=/inside/none", "").await;
    assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
    assert_eq!(get("/info.php?file=nowhere").await.0, "502");
    assert_eq!(get("/info.php?status=502").await, ok("sorry"));
    let gone = get("/info.php?status=404").await;
    assert_eq!(gone.0, "404", "only once");
    assert_eq!(get("/dead").await, ok("sorry"));
  }
}
