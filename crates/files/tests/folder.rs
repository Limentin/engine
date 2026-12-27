//! A real folder with everything in it that somebody could try.
#![cfg(test)]

mod tests {
  use std::path::{Path, PathBuf};
  use std::sync::Arc;

  use http::{HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode};
  use http_body_util::BodyExt;
  use limentin_config::{Coding, Files};
  use limentin_files::{FileBody, Folder, Found, Question};

  struct Place(PathBuf);

  impl Place {
    /// `outside.txt` lies next to the folder that is served.
    fn new(name: &str) -> Self {
      let place =
        std::env::temp_dir().join(format!("limentin-files-{name}-{}", std::process::id()));
      let _ = std::fs::remove_dir_all(&place);
      let place = Self(place);
      place.write("outside.txt", b"secret");
      place.write("www/index.html", b"<h1>start</h1>");
      place.write("www/app.js", b"let a;");
      place.write("www/deep/index.html", b"deep");
      place.write("www/list/b.txt", b"0123456789");
      place.write("www/list/.hidden", b"x");
      place
    }

    fn write(&self, name: &str, content: &[u8]) {
      let file = self.0.join(name);
      let folder = file.parent().expect("a folder");
      std::fs::create_dir_all(folder).expect("a new folder");
      std::fs::write(file, content).expect("a new file");
    }

    fn link(&self, to: impl AsRef<Path>, name: &str) {
      std::os::unix::fs::symlink(to, self.0.join(name)).expect("a link");
    }

    fn config(&self) -> Files {
      Files {
        folder: self.0.join("www"),
        index: vec!["index.html".to_owned()],
        endings: Vec::new(),
        fallback: None,
        otherwise: None,
        packed: Vec::new(),
        listing: false,
        hidden: false,
        charset: Some("utf-8".to_owned()),
        types: [("abc".to_owned(), HeaderValue::from_static("a/b"))].into(),
      }
    }
  }

  impl Drop for Place {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  fn choose(headers: &HeaderMap, offered: &[Coding]) -> Option<Coding> {
    let wanted = headers.get("accept-encoding")?.to_str().ok()?.to_owned();
    let mut offered = offered.iter().copied();
    offered.find(|coding| wanted.contains(coding.name()))
  }

  async fn ask(
    config: &Files,
    path: &str,
    headers: &[(&'static str, &str)],
  ) -> Option<Response<FileBody>> {
    let headers = headers.iter().map(|(name, value)| {
      let value = HeaderValue::from_str(value).expect("a value");
      (HeaderName::from_static(name), value)
    });
    let question = Question {
      method: Method::GET,
      path: path.to_owned(),
      shown_path: format!("/shown{path}"),
      query: Some("a=1".to_owned()),
      headers: headers.collect(),
      choose,
      mark: 7,
    };
    let folder = Arc::new(Folder::new(&config.folder).expect("a folder"));
    match folder.answer(Arc::new(config.clone()), question).await {
      Found::Answer(answer) => Some(answer),
      Found::Nothing | Found::Script(_) => None,
      Found::Trouble(error) => panic!("{path}: {error}"),
    }
  }

  async fn text(answer: Response<FileBody>) -> String {
    let bytes = answer.into_body().collect().await.expect("a body");
    String::from_utf8_lossy(&bytes.to_bytes()).into_owned()
  }

  #[tokio::test]
  async fn serves_files_and_the_index_of_folders() {
    let place = Place::new("serves");
    let config = place.config();
    for (path, kind, wanted) in [
      ("/", "text/html; charset=utf-8", "<h1>start</h1>"),
      ("/app.js", "text/javascript; charset=utf-8", "let a;"),
      ("/deep/", "text/html; charset=utf-8", "deep"),
      ("/list/b.txt", "text/plain; charset=utf-8", "0123456789"),
    ] {
      let answer = ask(&config, path, &[]).await.expect(path);
      assert_eq!(answer.status(), StatusCode::OK);
      assert_eq!(answer.headers()["content-type"], kind);
      assert!(answer.headers().contains_key("last-modified"));
      assert_eq!(text(answer).await, wanted);
    }
    let answer = ask(&config, "/deep", &[]).await.expect("a way");
    assert_eq!(answer.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(answer.headers()["location"], "/shown/deep/?a=1");
    for path in [
      "/none",
      "/app.js/",
      "/app.js/x",
      "/list/",
      "/list",
      "/list/.hidden",
    ] {
      assert!(ask(&config, path, &[]).await.is_none(), "{path}");
    }
    place.write("www/x.ABC", b"x");
    place.write("www/x.zzz", b"x");
    let kind = async |path| {
      let answer = ask(&config, path, &[]).await.expect("an answer");
      answer.headers()["content-type"].clone()
    };
    assert_eq!(kind("/x.ABC").await, "a/b");
    assert_eq!(kind("/x.zzz").await, "application/octet-stream");
  }

  #[tokio::test]
  async fn no_link_leads_out_of_the_folder() {
    let place = Place::new("links");
    let mut config = place.config();
    config.listing = true;
    place.link("../../outside.txt", "www/list/out.txt");
    place.link(place.0.join("outside.txt"), "www/list/far.txt");
    place.link("../..", "www/list/up");
    place.link("../app.js", "www/list/in.js");
    // Without the check, the system would open them.
    let there = std::fs::read(place.0.join("www/list/out.txt")).expect("the file");
    assert_eq!(there, b"secret");
    for path in [
      "/list/out.txt",
      "/list/far.txt",
      "/list/up/outside.txt",
      "/list/up/",
    ] {
      assert!(ask(&config, path, &[]).await.is_none(), "{path}");
    }
    let answer = ask(&config, "/list/in.js", &[])
      .await
      .expect("a link inside");
    assert_eq!(text(answer).await, "let a;");
    let page = ask(&config, "/list/", &[]).await.expect("a page");
    let page = text(page).await;
    assert!(page.contains("in.js") && page.contains("b.txt"));
    assert!(!page.contains("out.txt") && !page.contains("far") && !page.contains("hidden"));
    let json = ask(&config, "/list/", &[("accept", "application/json")]).await;
    let json = text(json.expect("a list")).await;
    let list: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    let mut entries = list.as_array().into_iter().flatten();
    let file = entries
      .find(|one| one["name"] == "b.txt")
      .expect("the file");
    assert_eq!((&file["size"], &file["type"]), (&10.into(), &"file".into()));
    assert!(file["mtime"].is_string());
  }

  #[tokio::test]
  async fn sends_nothing_twice_and_parts_of_files() {
    let place = Place::new("parts");
    let config = place.config();
    let answer = ask(&config, "/list/b.txt", &[]).await.expect("a file");
    let tag = answer.headers()["etag"].to_str().expect("text").to_owned();
    let same = ask(&config, "/list/b.txt", &[("if-none-match", &tag)]).await;
    let same = same.expect("an answer");
    assert_eq!(same.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(text(same).await, "");
    let part = ask(&config, "/list/b.txt", &[("range", "bytes=2-4")]).await;
    let part = part.expect("a part");
    assert_eq!(part.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(text(part).await, "234");
    let parts = ask(&config, "/list/b.txt", &[("range", "bytes=0-0,-1")]).await;
    let parts = parts.expect("parts");
    let length = parts.headers()["content-length"]
      .to_str()
      .expect("text")
      .to_owned();
    let body = text(parts).await;
    assert_eq!(body.len().to_string(), length);
    assert!(body.contains("\r\n\r\n0\r\n") && body.contains("\r\n\r\n9\r\n"));
    // Another content at the same length has another tag.
    std::thread::sleep(std::time::Duration::from_millis(20));
    place.write("www/list/b.txt", b"9876543210");
    let new = ask(&config, "/list/b.txt", &[("if-none-match", &tag)]).await;
    assert_eq!(new.expect("an answer").status(), StatusCode::OK);
  }

  #[tokio::test]
  async fn a_large_file_comes_piece_by_piece() {
    let place = Place::new("large");
    let config = place.config();
    let content: Vec<u8> = (0..1_000_000_u32)
      .map(|number| (number % 251) as u8)
      .collect();
    place.write("www/large.bin", &content);
    let answer = ask(&config, "/large.bin", &[]).await.expect("a file");
    let mut body = answer.into_body();
    let mut got = Vec::new();
    let mut pieces = 0;
    while let Some(frame) = body.frame().await {
      got.extend_from_slice(&frame.expect("a piece").into_data().expect("data"));
      pieces += 1;
    }
    assert_eq!((got == content, pieces), (true, 4));
    // It became shorter while it was sent: the client has to notice.
    let mut body = ask(&config, "/large.bin", &[])
      .await
      .expect("a file")
      .into_body();
    body.frame().await.expect("a piece").expect("a good one");
    place.write("www/large.bin", b"short");
    assert!(body.collect().await.is_err());
  }

  #[tokio::test]
  async fn packed_copies_and_a_fallback() {
    let place = Place::new("packed");
    let mut config = place.config();
    place.write("www/app.js.br", b"packed");
    let wants = [("accept-encoding", "gzip, br")];
    let answer = ask(&config, "/app.js", &wants).await.expect("a file");
    assert!(!answer.headers().contains_key("content-encoding"));
    config.packed = vec![Coding::Gzip, Coding::Brotli];
    let answer = ask(&config, "/app.js", &wants).await.expect("a file");
    assert_eq!(answer.headers()["content-encoding"], "br");
    assert_eq!(answer.headers()["vary"], "Accept-Encoding");
    assert_eq!(
      answer.headers()["content-type"],
      "text/javascript; charset=utf-8"
    );
    assert_eq!(text(answer).await, "packed");
    let answer = ask(&config, "/app.js", &[]).await.expect("a file");
    assert_eq!(answer.headers()["vary"], "Accept-Encoding");
    assert_eq!(text(answer).await, "let a;");
    config.fallback = Some("/index.html".to_owned());
    let answer = ask(&config, "/some/page", &[]).await.expect("the fallback");
    assert_eq!(text(answer).await, "<h1>start</h1>");
    config.fallback = Some("/none.html".to_owned());
    assert!(ask(&config, "/some/page", &[]).await.is_none());
  }

  #[tokio::test]
  async fn a_path_may_leave_out_an_ending() {
    let place = Place::new("endings");
    place.write("www/about.html", b"about");
    place.write("www/deep.html", b"beside");
    let mut config = place.config();
    assert!(ask(&config, "/about", &[]).await.is_none());
    config.endings = vec![".htm".to_owned(), ".html".to_owned()];
    let get = async |path: &str| text(ask(&config, path, &[]).await.expect("a file")).await;
    assert_eq!(get("/about").await, "about");
    assert_eq!(get("/deep").await, "beside");
    assert_eq!(get("/deep/").await, "deep");
    assert!(ask(&config, "/about/", &[]).await.is_none());
  }

  #[tokio::test]
  async fn a_new_folder_with_the_same_name_is_noticed() {
    let place = Place::new("swap");
    place.write("two/index.html", b"two");
    place.link("www", "current");
    let mut config = place.config();
    config.folder = place.0.join("current");
    let folder = Arc::new(Folder::new(&config.folder).expect("a folder"));
    let served = Arc::new(config.clone());
    let ask = async || {
      let question = Question {
        method: Method::GET,
        path: "/".to_owned(),
        shown_path: "/".to_owned(),
        query: None,
        headers: HeaderMap::new(),
        choose,
        mark: 7,
      };
      match Arc::clone(&folder)
        .answer(Arc::clone(&served), question)
        .await
      {
        Found::Answer(answer) => text(answer).await,
        _ => panic!("no answer"),
      }
    };
    assert_eq!(ask().await, "<h1>start</h1>");
    std::fs::remove_file(&config.folder).expect("no link");
    place.link("two", "current");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(ask().await, "two");
    config.folder = place.0.join("nowhere");
    assert!(Folder::new(&config.folder).is_err());
  }
}
