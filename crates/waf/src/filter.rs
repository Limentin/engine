use std::net::SocketAddr;

use http::{HeaderMap, Version};
use limentin_config::{Exception, FilterMode, RuleChoice};

use crate::api::Api;
use crate::engine::{Engine, Look, Run};
use crate::finding::Finding;
use crate::pattern::PathPattern;

/// What a client asks for, as it was sent.
#[derive(Clone, Copy)]
pub struct Head<'a> {
  pub client: SocketAddr,
  pub method: &'a str,
  pub version: Version,
  /// The path and the query, as they came.
  pub uri: &'a str,
  /// The path, cleaned up.
  pub path: &'a str,
  pub host: &'a str,
  pub headers: &'a HeaderMap,
}

/// Looks for attacks in requests.
pub struct Filter {
  config: limentin_config::Filter,
  engine: Option<Engine>,
  api: Option<Api>,
  /// For the findings that aren't from the engine, which has its own.
  exceptions: Vec<(Exception, Option<PathPattern>)>,
}

/// What became of one request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
  /// Nothing was found.
  Clean,
  /// Something was found, and the request went on.
  Found,
  Refused,
  /// Nothing was found, but the body was too long to be read.
  Unread,
}

impl Verdict {
  #[must_use]
  pub fn name(self) -> &'static str {
    match self {
      Self::Clean => "clean",
      Self::Found => "found",
      Self::Refused => "refused",
      Self::Unread => "unread",
    }
  }
}

/// What a filter knows about one request.
pub struct Check {
  mode: FilterMode,
  is_read: bool,
  pub findings: Vec<Finding>,
  pub score: u32,
  /// The status for a client that sends something like this, if it is bad enough.
  pub status: Option<u16>,
  /// For the answer.
  run: Option<Run>,
}

impl Check {
  #[must_use]
  pub fn verdict(&self) -> Verdict {
    match (self.status, self.mode) {
      (Some(_), FilterMode::Block) => Verdict::Refused,
      _ if self.status.is_some() || !self.findings.is_empty() => Verdict::Found,
      _ if !self.is_read => Verdict::Unread,
      _ => Verdict::Clean,
    }
  }

  fn add(&mut self, look: Result<Look, String>) {
    let look = look.unwrap_or_else(|error| {
      // Whatever the engine can't read, an application might.
      let reason = format!("The rules can't read it: {error}");
      Look {
        findings: vec![Finding::own("unreadable", reason, None)],
        score: 0,
        refused: Some(400),
      }
    });
    self.findings.extend(look.findings);
    self.score = self.score.max(look.score);
    let status = look.refused.map(|status| match status {
      400..=599 => status,
      _ => 403,
    });
    self.status = self.status.or(status);
  }
}

impl Filter {
  /// # Errors
  /// When the rules or the description of the API can't be used.
  pub fn load(config: &limentin_config::Filter) -> Result<Self, String> {
    let wrong = |error: String| format!("filter {}: {error}", config.name);
    let api = config.api.as_ref().map(Api::load).transpose();
    let exceptions = config.exceptions.iter().map(|one| {
      let path = one.path.as_deref().map(PathPattern::new);
      (one.clone(), path)
    });
    Ok(Self {
      engine: Engine::load(config).map_err(wrong)?,
      api: api.map_err(wrong)?,
      exceptions: exceptions.collect(),
      config: config.clone(),
    })
  }

  #[must_use]
  pub fn config(&self) -> &limentin_config::Filter {
    &self.config
  }

  /// How many rules it has, and how many operations its API.
  #[must_use]
  pub fn size(&self) -> (usize, usize) {
    (
      self.engine.as_ref().map_or(0, Engine::count),
      self.api.as_ref().map_or(0, Api::count),
    )
  }

  /// Checks a request. `body` is `None` if it was too long. A long body takes long, so not on a
  /// thread that serves others.
  #[must_use]
  pub fn check(&self, head: &Head, body: Option<&[u8]>, mode: FilterMode) -> Check {
    let mut check = Check {
      mode,
      is_read: body.is_some(),
      findings: Vec::new(),
      score: 0,
      status: None,
      run: None,
    };
    if let Some(engine) = &self.engine {
      let look = engine.read(head, body.unwrap_or_default());
      let look = look.map(|(run, look)| {
        check.run = Some(run);
        look
      });
      check.add(look);
    }
    for (finding, status) in self.api.iter().flat_map(|api| api.check(head, body)) {
      if !self.is_exception(&finding, head.path) {
        check.findings.push(finding);
        check.status.get_or_insert(status);
      }
    }
    check
  }

  /// Checks the start of an answer. Before, `check` has to be the one of its request.
  pub fn check_answer(&self, check: &mut Check, (status, headers): (u16, &HeaderMap), body: &[u8]) {
    let run = check.run.take();
    if let Some(engine) = &self.engine
      && let Some(mut run) = run
    {
      let look = engine.read_answer(&mut run, (status, headers), body);
      check.add(look);
    }
  }

  fn is_exception(&self, finding: &Finding, path: &str) -> bool {
    self.exceptions.iter().any(|(exception, pattern)| {
      let rule = exception.rule.as_ref();
      rule.is_none_or(|rule| *rule == RuleChoice::Named(finding.rule.clone()))
        && pattern.as_ref().is_none_or(|pattern| pattern.covers(path))
        && (exception.field.is_none() || exception.field == finding.field)
    })
  }
}

#[cfg(test)]
mod tests {
  use std::sync::{Arc, LazyLock};

  use http::{HeaderName, HeaderValue};
  use limentin_config::Config;

  use super::*;

  fn load(filter: &str) -> Result<Filter, String> {
    let config = Config::parse(&format!(
      "[[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:18080\"\nroutes = [{{ path = \"/\", \
       pool = \"p\" }}]\n[[pools]]\nname = \"p\"\nservers = [\"127.0.0.1:1\"]\n[[filters]]\nname = \
       \"web\"\n{filter}"
    ));
    let config = config.map_err(|error| error.to_string())?;
    Filter::load(config.filters.first().expect("a filter"))
  }

  /// Reading all rules takes a moment.
  static USUAL: LazyLock<Arc<Filter>> =
    LazyLock::new(|| Arc::new(load("mode = \"block\"\nanswers = {}").expect("the usual rules")));

  const JSON: &str = "application/json";
  const FORM: &str = "application/x-www-form-urlencoded";

  /// As a browser sends it.
  fn check(filter: &Filter, uri: &str, kind: &str, body: Option<&[u8]>) -> Check {
    let mut headers = HeaderMap::new();
    for (name, value) in [
      ("host", "shop.example.com"),
      (
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0",
      ),
      ("accept", "text/html,application/json"),
      ("content-type", kind),
    ] {
      let value = HeaderValue::from_str(value).expect("a value");
      headers.insert(HeaderName::from_static(name), value);
    }
    let has_body = body.is_none_or(|body| !body.is_empty());
    if !has_body {
      headers.remove("content-type");
    }
    let length = body.map_or(9_000_000, <[u8]>::len);
    headers.insert("content-length", length.into());
    let head = Head {
      client: SocketAddr::from(([192, 0, 2, 1], 5000)),
      method: if has_body { "POST" } else { "GET" },
      version: Version::HTTP_11,
      uri,
      path: uri.split('?').next().unwrap_or_default(),
      host: "shop.example.com",
      headers: &headers,
    };
    filter.check(&head, body, filter.config().mode)
  }

  fn rules(check: &Check) -> Vec<&str> {
    let findings = check.findings.iter();
    findings.map(|finding| finding.rule.as_str()).collect()
  }

  const ATTACK: &str = "/search?q=1%27%20OR%20%271%27=%271%27%20--%20";

  #[test]
  fn attacks_are_refused_and_the_rest_gets_through() {
    for (uri, kind, body, wanted) in [
      ("/search?q=blue+shoes", "", "", Verdict::Clean),
      (ATTACK, "", "", Verdict::Refused),
      ("/x", FORM, "text=hello+there", Verdict::Clean),
      (
        "/x",
        FORM,
        "text=<script>alert(1)</script>",
        Verdict::Refused,
      ),
      ("/x", JSON, "{\"a\": {\"b\": \"hello\"}}", Verdict::Clean),
      (
        "/x",
        JSON,
        "{\"a\": {\"b\": \"; cat /etc/passwd\"}}",
        Verdict::Refused,
      ),
      ("/x?file=../../../etc/passwd", "", "", Verdict::Refused),
    ] {
      let check = check(&USUAL, uri, kind, Some(body.as_bytes()));
      assert_eq!(check.verdict(), wanted, "{uri} {body} {:?}", check.findings);
      assert_eq!(check.score >= 5, wanted == Verdict::Refused, "{uri} {body}");
    }
  }

  #[test]
  fn findings_say_where_and_why() {
    let body = b"{\"user\": {\"note\": \"<script>alert(1)</script>\"}}";
    let check = check(&USUAL, "/x", JSON, Some(body));
    let finding = check.findings.iter().find(|one| one.rule == "941110");
    let finding = finding.expect("the rule about scripts");
    assert_eq!(finding.place, "value.json.user.note");
    assert!(finding.reason.contains("XSS"), "{}", finding.reason);
    assert!(finding.sample.contains("<script"), "{}", finding.sample);
  }

  #[test]
  fn watching_refuses_nothing() {
    let filter = load("").expect("a filter");
    let check = check(&filter, ATTACK, "", Some(b""));
    assert_eq!(check.verdict(), Verdict::Found);
    assert_eq!(check.status, Some(403));
  }

  #[test]
  fn what_nobody_can_read_is_refused() {
    for (kind, body) in [
      (JSON, "{\"a\": "),
      ("application/xml", "<a><b></a>"),
      (
        "multipart/form-data; boundary=x",
        "--x\r\nContent-Disposition: form-data; name=\"a\"\r\n",
      ),
    ] {
      let check = check(&USUAL, "/x", kind, Some(body.as_bytes()));
      assert_eq!(
        check.verdict(),
        Verdict::Refused,
        "{kind}: {:?}",
        check.findings
      );
    }
  }

  #[test]
  fn a_body_that_was_not_read_is_no_clean_one() {
    let unread = check(&USUAL, "/upload", FORM, None);
    assert_eq!(unread.verdict(), Verdict::Unread);
    let bad = check(&USUAL, ATTACK, FORM, None);
    assert_eq!(bad.verdict(), Verdict::Refused);
  }

  #[test]
  fn an_exception_is_as_wide_as_it_says() {
    let text = "/notes?text=%3Cscript%3Ealert(1)%3C/script%3E";
    let other = "/notes?other=%3Cscript%3Ealert(1)%3C/script%3E";
    let elsewhere = "/shop?text=%3Cscript%3Ealert(1)%3C/script%3E";
    let verdicts = |except: &str| {
      let filter = load(&format!("mode = \"block\"\nexcept = [{{ {except} }}]"));
      let filter = filter.expect("a filter");
      [text, other, elsewhere].map(|uri| check(&filter, uri, "", Some(b"")).verdict())
    };
    let (clean, refused) = (Verdict::Clean, Verdict::Refused);
    for (except, wanted) in [
      ("rule = 942100", [refused; 3]),
      ("rule = \"attack-xss\"", [clean; 3]),
      (
        "rule = \"attack-xss\", path = \"/notes\"",
        [clean, clean, refused],
      ),
      (
        "rule = \"attack-xss\", field = \"value.text\"",
        [clean, refused, clean],
      ),
      (
        "path = \"/notes\", field = \"value.text\"",
        [clean, refused, refused],
      ),
      (
        "rule = \"941000-941999\", field = \"value.text\"",
        [clean, refused, clean],
      ),
      ("path = \"/notes\"", [clean, clean, refused]),
    ] {
      assert_eq!(verdicts(except), wanted, "{except}");
    }
  }

  #[test]
  fn exceptions_for_nothing_are_mistakes() {
    for (except, wanted) in [
      ("rule = 5", "there is no rule 5"),
      ("rule = \"attack-sql\"", "no rule has the tag attack-sql"),
    ] {
      let error = load(&format!("except = [{{ {except} }}]")).err();
      let error = error.unwrap_or_default();
      assert!(error.contains(wanted), "{error}");
    }
  }

  #[test]
  fn a_higher_level_can_be_watched_first() {
    // An apostrophe between letters is enough for level 2.
    let uri = "/x?name=%22O%27Brien%22%20or%20%22Smith%22%3D1";
    let strict = load("mode = \"block\"\nlevel = 3").expect("a filter");
    assert_eq!(
      check(&strict, uri, "", Some(b"")).verdict(),
      Verdict::Refused
    );
    let watching = load("mode = \"block\"\nscore = 1000\nwatch_level = 3").expect("a filter");
    let found = check(&watching, uri, "", Some(b""));
    assert_eq!(found.verdict(), Verdict::Found);
    assert!(found.findings.iter().any(|one| !one.counts));
  }

  #[test]
  fn own_rules_count_too() {
    let folder = tempfile::tempdir().expect("a folder");
    let file = folder.path().join("own.conf");
    let rule = "SecRule ARGS:coupon \"@streq FREE\" \"id:1000,phase:2,deny,status:410,msg:'Old'\"";
    std::fs::write(&file, rule).expect("a file");
    let own = format!("mode = \"block\"\nown_rules = [{file:?}]");
    for more in ["", "\nattacks = false"] {
      let filter = load(&format!("{own}{more}")).expect("a filter");
      let bad = check(&filter, "/x?coupon=FREE", "", Some(b""));
      assert_eq!((rules(&bad), bad.status), (vec!["1000"], Some(410)));
      let good = check(&filter, "/x?coupon=GOOD", "", Some(b""));
      assert_eq!(good.verdict(), Verdict::Clean);
    }
    std::fs::write(&file, "SecRule ARGS \"@rx (\" \"id:1001\"").expect("a file");
    assert!(load(&own).is_err());
  }

  #[test]
  fn answers_do_not_give_away_errors() {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("text/html"));
    let leak = b"<b>Warning</b>: You have an error in your SQL syntax; check the manual that \
                 corresponds to your MySQL server version";
    for (body, wanted) in [
      (&b"<p>Welcome"[..], Verdict::Clean),
      (leak, Verdict::Refused),
    ] {
      let mut request = check(&USUAL, "/", "", Some(b""));
      assert_eq!(request.verdict(), Verdict::Clean);
      USUAL.check_answer(&mut request, (200, &headers), body);
      assert_eq!(request.verdict(), wanted, "{:?}", request.findings);
      assert!(request.findings.iter().all(|one| one.sample == "***"));
    }
  }

  #[test]
  fn survives_whatever_strangers_send() {
    let bodies = [
      "{\"a\":[1,2,{\"b\":\"c\"}]}",
      "a=b&c=%41%zz&d",
      "<a b=\"c\">&amp;</a>",
    ];
    for kind in [
      JSON,
      FORM,
      "text/xml",
      "multipart/form-data; boundary=a",
      "\u{1}",
    ] {
      for body in bodies {
        for end in 0..=body.len() {
          let cut = body.as_bytes().get(..end).unwrap_or_default();
          let kind = if kind == "\u{1}" { "x" } else { kind };
          let _ = check(&USUAL, "/%zz/%00?a=%&%=&&==", kind, Some(cut));
        }
      }
    }
    let deep = "[".repeat(100_000);
    assert_eq!(
      check(&USUAL, "/", JSON, Some(deep.as_bytes())).verdict(),
      Verdict::Refused
    );
  }
}
