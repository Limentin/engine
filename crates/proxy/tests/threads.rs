//! How many threads there are. The first gateway of a process decides it, so this is alone here.
#![cfg(test)]

mod tests {
  use limentin_config::Config;
  use limentin_proxy::Gateway;

  fn config(limits: &str) -> Config {
    let text = format!(
      "[[virtual_servers]]\nname = \"web\"\nlisten = \"127.0.0.1:0\"\n\
       routes = [{{ path = \"/\", rules = [{{ answer = {{ text = \"hi\" }} }}] }}]\n{limits}"
    );
    Config::parse(&text).expect("a config")
  }

  #[tokio::test]
  async fn the_config_says_how_many_threads_there_are_until_the_next_start() {
    let first = config("[limits]\nthreads = 3");
    let gateway = Gateway::start(first).await.expect("a gateway");
    assert_eq!(limentin_workers::count(), 3);
    let same = gateway.apply(config("[limits]\nthreads = 3")).await;
    assert_eq!(same, Ok(Vec::new()));
    let notes = gateway.apply(config("[limits]\nthreads = 5")).await;
    assert_eq!(
      notes,
      Ok(vec![
        "limits.threads counts from the next start on".to_owned()
      ])
    );
    assert_eq!(limentin_workers::count(), 3);
  }
}
