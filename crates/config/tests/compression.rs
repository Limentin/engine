#![cfg(test)]

mod tests {
  use limentin_config::{Coding, Compression, Config, Levels};

  fn compression(text: &str) -> Result<Compression, String> {
    let text = format!(
      "[[virtual_servers]]\nname = \"a\"\nlisten = \"127.0.0.1:1\"\nroutes = [{{ path = \"/\", files = \"/srv\" }}]\ncompression = {text}"
    );
    let config = Config::parse(&text).map_err(|error| error.to_string())?;
    let mut servers = config.virtual_servers.into_iter();
    let compression = servers.next().and_then(|server| server.compression);
    Ok(compression.expect("compression"))
  }

  #[test]
  fn each_coding_has_a_level_of_its_own() {
    let usual = compression("{}").expect("good").levels;
    // What the reference in the guide says is what counts.
    assert_eq!(usual, Levels::default());
    let some = compression("{ levels = { zstd = 19, br = 0 } }").expect("good");
    assert_eq!(some.levels.of(Coding::Zstd), 19);
    assert_eq!(some.levels.of(Coding::Brotli), 0);
    assert_eq!(some.levels.of(Coding::Gzip), usual.gzip);
  }

  #[test]
  fn refuses_levels_that_do_not_exist() {
    for (levels, wanted) in [
      ("zstd = 0", "from 1 to 19"),
      ("zstd = 20", "from 1 to 19"),
      ("br = 12", "from 0 to 11"),
      ("gzip = 0", "from 1 to 9"),
      ("gzip = 10", "from 1 to 9"),
      ("deflate = 5", "deflate"),
    ] {
      let error = compression(&format!("{{ levels = {{ {levels} }} }}")).expect_err(levels);
      assert!(error.contains(wanted), "{levels}: {error}");
    }
  }
}
