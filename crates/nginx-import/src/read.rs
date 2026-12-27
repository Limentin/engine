//! Reads the files of NGINX as NGINX does it: words, quotes, blocks and includes.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::folder::Folder;

/// Files in files, and blocks in blocks. More is a circle.
const DEEPEST: usize = 40;
const MOST_FILES: usize = 10_000;
const MOST_LINES: usize = 1_000_000;

/// Where something is written.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Place {
  pub file: Arc<str>,
  pub line: usize,
}

impl fmt::Display for Place {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}:{}", self.file, self.line)
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Word {
  pub text: String,
  /// In quotes, `on` is a text like any other.
  pub quoted: bool,
}

/// One line of the config: `listen 80;`, or a block such as `server { … }`.
#[derive(Debug)]
pub struct Directive {
  /// Its number, in the order of reading.
  pub id: usize,
  pub place: Place,
  pub name: String,
  pub words: Vec<Word>,
  pub block: Option<Vec<Directive>>,
}

impl Directive {
  /// The word at this position, or nothing.
  pub fn word(&self, at: usize) -> &str {
    self.words.get(at).map_or("", |word| word.text.as_str())
  }

  pub fn texts(&self) -> impl Iterator<Item = &str> {
    self.words.iter().map(|word| word.text.as_str())
  }

  pub fn inner(&self) -> &[Directive] {
    self.block.as_deref().unwrap_or_default()
  }

  /// As somebody wrote it, more or less.
  pub fn show(&self) -> String {
    let mut text = self.name.clone();
    for word in &self.words {
      text.push(' ');
      match word.quoted {
        true => text.push_str(&format!("{:?}", word.text)),
        false => text.push_str(&word.text),
      }
    }
    if self.block.is_some() {
      text.push_str(" { … }");
    }
    text
  }
}

/// Reads a file and all that it includes.
///
/// # Errors
/// Says where the text isn't a config of NGINX, or which file can't be read.
pub fn read(folder: &dyn Folder, path: &Path) -> Result<Vec<Directive>, String> {
  let mut reader = Reader {
    folder,
    // Names in the config count from here, whatever file they are in.
    home: path.parent().map(Path::to_owned).unwrap_or_default(),
    next: 0,
    files: 0,
    lines: 0,
  };
  reader.file(path, 0)
}

struct Reader<'a> {
  folder: &'a dyn Folder,
  home: PathBuf,
  next: usize,
  files: usize,
  lines: usize,
}

impl Reader<'_> {
  fn file(&mut self, path: &Path, depth: usize) -> Result<Vec<Directive>, String> {
    self.files += 1;
    if depth > DEEPEST || self.files > MOST_FILES {
      return Err(format!(
        "{}: too many files include each other",
        path.display()
      ));
    }
    let text = self.folder.read(path);
    let text = text.map_err(|error| format!("{}: {error}", path.display()))?;
    self.lines += text.lines().count();
    if self.lines > MOST_LINES {
      return Err(format!("{}: the config is too long", path.display()));
    }
    let shown = path.strip_prefix(&self.home).unwrap_or(path);
    let mut words = Words {
      file: shown.display().to_string().into(),
      rest: &text,
      line: 1,
    };
    self.block(&mut words, false, depth)
  }

  /// What is written until the end of a block or of a file.
  fn block(
    &mut self,
    words: &mut Words<'_>,
    is_block: bool,
    depth: usize,
  ) -> Result<Vec<Directive>, String> {
    if depth > DEEPEST {
      return Err(format!("{}: the blocks are too deep", words.place()));
    }
    let mut all = Vec::new();
    loop {
      let start = words.next()?;
      let place = words.place();
      let name = match start {
        Piece::Word(word) => word.text,
        Piece::End if is_block => return Err(format!("{place}: a block has no end")),
        Piece::End => return Ok(all),
        Piece::Close if is_block => return Ok(all),
        Piece::Close => return Err(format!("{place}: }} without a block")),
        // NGINX refuses both, but a stray one means nothing.
        Piece::Semicolon => continue,
        Piece::Open => return Err(format!("{place}: a block needs a name")),
      };
      let id = self.next;
      self.next += 1;
      let mut arguments = Vec::new();
      let block = loop {
        match words.next()? {
          Piece::Word(word) => arguments.push(word),
          Piece::Semicolon => break None,
          Piece::Open if name.ends_with("_by_lua_block") => {
            words.skip_code()?;
            break Some(Vec::new());
          }
          Piece::Open => break Some(self.block(words, true, depth + 1)?),
          Piece::Close | Piece::End => {
            return Err(format!("{place}: {name} has no ; at its end"));
          }
        }
      };
      let one = Directive {
        id,
        place,
        name,
        words: arguments,
        block,
      };
      if one.name == "include" && one.block.is_none() {
        let included = self.include(&one, depth);
        all.push(one);
        all.extend(included?);
      } else {
        all.push(one);
      }
    }
  }

  fn include(&mut self, one: &Directive, depth: usize) -> Result<Vec<Directive>, String> {
    let name = one.word(0);
    let path = self.home.join(name);
    let files = if name.contains(['*', '?', '[']) {
      self.folder.find(&path)
    } else {
      vec![path]
    };
    let mut all = Vec::new();
    for file in files {
      let read = self.file(&file, depth + 1);
      all.extend(read.map_err(|error| format!("{}: include: {error}", one.place))?);
    }
    Ok(all)
  }
}

enum Piece {
  Word(Word),
  Semicolon,
  Open,
  Close,
  End,
}

struct Words<'a> {
  file: Arc<str>,
  rest: &'a str,
  line: usize,
}

impl Words<'_> {
  fn place(&self) -> Place {
    Place {
      file: Arc::clone(&self.file),
      line: self.line,
    }
  }

  fn peek(&self) -> Option<char> {
    self.rest.chars().next()
  }

  fn take(&mut self) -> Option<char> {
    let mut letters = self.rest.chars();
    let letter = letters.next()?;
    self.rest = letters.as_str();
    self.line += usize::from(letter == '\n');
    Some(letter)
  }

  fn next(&mut self) -> Result<Piece, String> {
    loop {
      match self.peek() {
        None => return Ok(Piece::End),
        Some(letter) if letter.is_whitespace() || letter == '\u{feff}' => drop(self.take()),
        Some('#') => while !matches!(self.take(), None | Some('\n')) {},
        Some(_) => break,
      }
    }
    let sign = match self.peek() {
      Some(';') => Piece::Semicolon,
      Some('{') => Piece::Open,
      Some('}') => Piece::Close,
      Some(quote @ ('"' | '\'')) => return self.quoted(quote).map(Piece::Word),
      _ => return Ok(Piece::Word(self.plain())),
    };
    self.take();
    Ok(sign)
  }

  fn plain(&mut self) -> Word {
    let mut text = String::new();
    while let Some(letter) = self.peek() {
      // `${name}` is one word, although a brace begins a block everywhere else.
      let is_variable = letter == '{' && text.ends_with('$');
      if letter.is_whitespace() || letter == ';' || (letter == '{' && !is_variable) {
        break;
      }
      self.take();
      if letter == '\\' {
        self.escaped(&mut text);
      } else {
        text.push(letter);
      }
    }
    Word {
      text,
      quoted: false,
    }
  }

  fn quoted(&mut self, quote: char) -> Result<Word, String> {
    let place = self.place();
    self.take();
    let mut text = String::new();
    loop {
      match self.take() {
        Some(letter) if letter == quote => break,
        Some('\\') => self.escaped(&mut text),
        Some(letter) => text.push(letter),
        None => return Err(format!("{place}: the text in quotes has no end")),
      }
    }
    match self.peek() {
      None | Some(';' | '{' | ')') => {}
      Some(letter) if letter.is_whitespace() => {}
      Some(_) => return Err(format!("{place}: a space is missing after the quotes")),
    }
    Ok(Word { text, quoted: true })
  }

  /// What `\` and the next letter mean. Regular expressions keep theirs.
  fn escaped(&mut self, text: &mut String) {
    match self.take() {
      Some(letter @ ('"' | '\'' | '\\')) => text.push(letter),
      Some('t') => text.push('\t'),
      Some('r') => text.push('\r'),
      Some('n') => text.push('\n'),
      Some(letter) => text.extend(['\\', letter]),
      None => text.push('\\'),
    }
  }

  /// Over a block of Lua, whose braces come in pairs outside of texts and comments.
  fn skip_code(&mut self) -> Result<(), String> {
    let place = self.place();
    let mut depth = 1;
    while depth > 0 {
      match self.take() {
        None => return Err(format!("{place}: the block has no end")),
        Some('{') => depth += 1,
        Some('}') => depth -= 1,
        Some('-') if self.peek() == Some('-') => while !matches!(self.take(), None | Some('\n')) {},
        Some(quote @ ('"' | '\'')) => loop {
          match self.take() {
            Some('\\') => drop(self.take()),
            Some(letter) if letter == quote => break,
            Some(_) => {}
            None => return Err(format!("{place}: a text in the block has no end")),
          }
        },
        Some(_) => {}
      }
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::folder::tests::Files;

  fn show(all: &[Directive]) -> Vec<String> {
    let mut lines = Vec::new();
    for one in all {
      lines.push(format!("{} {}", one.place, one.show()));
      lines.extend(show(one.inner()));
    }
    lines
  }

  fn read_one(text: &str) -> Result<Vec<Directive>, String> {
    read(
      &Files::of(&[("/n/nginx.conf", text)]),
      Path::new("/n/nginx.conf"),
    )
  }

  #[test]
  fn words_quotes_comments_and_blocks() {
    let text = "a 1; # no\nb \"x;y\" 'it\\'s' {\n  c ${d}e \\.php$; }\nlog '{\"a\": \"$b\"}';";
    let all = read_one(text).expect("a config");
    assert_eq!(
      show(&all),
      [
        "nginx.conf:1 a 1",
        "nginx.conf:2 b \"x;y\" \"it's\" { … }",
        "nginx.conf:3 c ${d}e \\.php$",
        "nginx.conf:4 log \"{\\\"a\\\": \\\"$b\\\"}\"",
      ]
    );
  }

  #[test]
  fn a_block_of_lua_is_one_directive() {
    let text = "content_by_lua_block {\n if x then -- }\n  ngx.say(\"}\") end\n t = {}\n}\nnext 1;";
    let all = read_one(text).expect("a config");
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].place.line, 6);
  }

  #[test]
  fn includes_come_in_order_and_count_from_the_first_file() {
    let files = Files::of(&[
      (
        "/n/nginx.conf",
        "a; include sites/*.conf; include /other/x; z;",
      ),
      ("/n/sites/2.conf", "two;"),
      ("/n/sites/1.conf", "one; include part/p;"),
      ("/n/sites/no.txt", "never;"),
      ("/n/part/p", "part;"),
      ("/other/x", "x;"),
    ]);
    let all = read(&files, Path::new("/n/nginx.conf")).expect("a config");
    let names: Vec<_> = all.iter().filter(|one| one.name != "include").collect();
    let names: Vec<_> = names.iter().map(|one| one.name.as_str()).collect();
    assert_eq!(names, ["a", "one", "part", "two", "x", "z"]);
  }

  #[test]
  fn what_nginx_would_refuse_is_refused_with_its_place() {
    for (text, why) in [
      ("a {\n b;", ":2: a block has no end"),
      ("a;\n}", ":2: } without a block"),
      ("a b", "has no ;"),
      ("a \"b", "has no end"),
      ("a \"b\"c;", "a space is missing"),
      ("include nginx.conf;", "include each other"),
      ("include none.conf;", "none.conf"),
      ("x_by_lua_block { \"", "no end"),
    ] {
      let error = read_one(text).expect_err(text);
      assert!(error.contains(why), "{text}: {error}");
    }
    let deep = "a {".repeat(100);
    assert!(read_one(&deep).expect_err("deep").contains("too deep"));
  }
}
