use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode};
use limentin_config::Config;
use limentin_proxy::Gateway;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

use super::tools::*;

/// A pool whose server is another gateway, since that one speaks HTTP/3.
fn pool(server: std::net::SocketAddr, http3: &str) -> String {
  format!(
    r#"
    servers = ["{server}"]
    http3 = {http3}
    tls = {{ name = "shop.test", authorities = "DIR/authority.pem" }}
    "#
  )
}

#[tokio::test]
async fn requests_get_there_and_answers_come_back_whole() {
  let files = Files::new("to-backend");
  let (_behind, server) = files.gateway("", "", "").await;
  let (gateway, address) = files
    .gateway_to(&pool(server, "true"), METRICS, "", "")
    .await;
  let mut open = files.client().open(address).await.expect("a connection");

  let answer = open.get("/a?b=c").await.expect("an answer");
  assert_eq!(answer.status, StatusCode::OK);
  let text = answer.text();
  assert!(text.starts_with("GET /a?b=c\n"), "{text}");
  // What the second gateway saw of the first.
  assert!(text.contains("x-saw: 3 h3 yes shop.test\n"), "{text}");
  assert!(text.contains("bytes: 0\n"), "{text}");

  let trailers = HeaderMap::from_iter([(
    "x-sum".parse().expect("a name"),
    HeaderValue::from_static("7"),
  )]);
  let body = vec![Bytes::from(vec![1; 100_000]); 5];
  let answer = open.send(post("/up"), &body, Some(trailers)).await;
  assert!(
    answer
      .expect("an answer")
      .text()
      .contains("bytes: 500000\n")
  );

  check_big(&open.get("/big").await.expect("an answer"));
  assert!(open.get("/cut").await.is_err(), "it must not look complete");
  let head = open.send(
    {
      let mut head = get("/a");
      *head.method_mut() = http::Method::HEAD;
      head
    },
    &[],
    None,
  );
  let head = head.await.expect("an answer");
  assert_eq!((head.status, head.body.len()), (StatusCode::OK, 0));
  wait_for(&gateway, "limentin_pool_http3_requests_total{pool=\"p\"} 5").await;
  wait_for(
    &gateway,
    "limentin_pool_http3_fallbacks_total{pool=\"p\"} 0",
  )
  .await;
}

#[tokio::test]
async fn without_udp_everything_goes_over_tcp() {
  let files = Files::new("fallback");
  let (_behind, server) = files.gateway("", "http3 = false", "").await;
  // Takes the packets and says nothing, like most firewalls.
  let _silent = UdpSocket::bind(server).await.expect("the port");
  let (_gateway, address) = files.gateway_to(&pool(server, "true"), "", "", "").await;
  let mut open = files.client().open(address).await.expect("a connection");
  let start = Instant::now();
  let first = open.get("/").await.expect("an answer").text();
  assert!(first.contains("x-saw: 2 h2 yes shop.test\n"), "{first}");
  assert!(start.elapsed() < Duration::from_secs(1), "a short wait");
  let start = Instant::now();
  for _ in 0..5 {
    let answer = open.get("/").await.expect("an answer");
    assert_eq!(answer.status, StatusCode::OK);
  }
  assert!(
    start.elapsed() < Duration::from_millis(250),
    "no more waits"
  );

  let only = pool(server, "\"only\"");
  let more = "limits = { connect_timeout_seconds = 1 }";
  let (_gateway, address) = files.gateway_to(&only, more, "", "").await;
  let mut open = files.client().open(address).await.expect("a connection");
  let answer = open.get("/").await.expect("an answer");
  assert_eq!(answer.status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn many_requests_share_a_few_connections() {
  let files = Files::new("shared");
  let (behind, server) = files.gateway(METRICS, "", "").await;
  let (_gateway, address) = files
    .gateway_to(&pool(server, "\"only\""), "", "", "")
    .await;
  let mut all = JoinSet::new();
  for _ in 0..3 {
    let open = files.client().open(address).await.expect("a connection");
    let open = std::sync::Arc::new(open);
    for _ in 0..80 {
      let mut one = open.again();
      let open = std::sync::Arc::clone(&open);
      all.spawn(async move {
        let answer = one.get("/slow").await.expect("an answer");
        drop(open);
        answer.status
      });
    }
  }
  let statuses = all.join_all().await;
  assert!(statuses.iter().all(|status| *status == StatusCode::OK));
  let text = metrics(&behind).await;
  let count = text
    .lines()
    .find_map(|line| line.strip_prefix("limentin_http3_connections_total "))
    .and_then(|count| count.parse::<u32>().ok())
    .expect("a number");
  assert!((3..=6).contains(&count), "{count} for 240 requests");
}

#[tokio::test]
async fn a_server_that_restarts_is_found_again() {
  let files = Files::new("restart");
  let (behind, server) = files.gateway("", "", "").await;
  let (_gateway, address) = files
    .gateway_to(&pool(server, "\"only\""), "", "", "")
    .await;
  let mut open = files.client().open(address).await.expect("a connection");
  assert_eq!(open.get("/").await.expect("one").status, StatusCode::OK);
  behind.stop().await;
  drop(behind);
  let answer = open.get("/").await.expect("an answer");
  assert_eq!(answer.status, StatusCode::BAD_GATEWAY);
  let backend = format!("servers = [\"{}\"]", backend().await);
  let config = Config::parse(&files.config(server, &backend, "", "", "")).expect("a config");
  let _again = Gateway::start(config).await.expect("a gateway");
  assert_eq!(open.get("/").await.expect("one").status, StatusCode::OK);
}

#[tokio::test]
async fn health_checks_ask_over_http3() {
  let files = Files::new("health");
  let (_behind, server) = files.gateway("", "", "").await;
  let (_other, without) = files.gateway("", "http3 = false", "").await;
  for (server, http3, state) in [
    (server, "\"only\"", "up"),
    (server, "true", "up"),
    (without, "true", "up"),
    (without, "\"only\"", "down"),
  ] {
    let pool = format!(
      "{}\nhealth = {{ path = \"/up\", host = \"shop.test\", interval_seconds = 1, timeout_seconds = 1, rise = 1, fall = 1 }}",
      pool(server, http3)
    );
    let (gateway, _) = files.gateway_to(&pool, "", "", "").await;
    let start = Instant::now();
    loop {
      let status = gateway.status();
      let found = status.pools[0].servers[0].state;
      if found == state {
        break;
      }
      assert!(start.elapsed() < SOON, "{found} instead of {state}");
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
  }
}

#[tokio::test]
async fn a_request_without_effect_moves_to_another_connection() {
  let files = Files::new("moves");
  let server = super::raw::server_for_one(&files);
  let (_gateway, address) = files
    .gateway_to(&pool(server, "\"only\""), "", "", "")
    .await;
  let mut open = files.client().open(address).await.expect("a connection");
  for _ in 0..4 {
    let answer = open.get("/").await.expect("an answer");
    assert_eq!(answer.status, StatusCode::OK);
  }
  // The server may have done something with this one.
  let answer = open.send(post("/"), &[], None).await;
  assert_eq!(answer.expect("an answer").status, StatusCode::BAD_GATEWAY);
}
