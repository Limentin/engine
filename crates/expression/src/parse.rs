use crate::condition::{Order, Test};
use crate::regular::RegularExpression;
use crate::{ExpressionError, Field, Network, wrong};

/// Deeper brackets are a mistake or an attack on the stack.
const DEEPEST: usize = 50;

pub fn parse(text: &str) -> Result<Test, ExpressionError> {
  let mut parser = Parser {
    words: words(text)?,
    at: 0,
  };
  let test = parser.any(0)?;
  match parser.next() {
    None => Ok(test),
    Some(word) => wrong(format!(
      "expected and, or, or the end before {}",
      word.show()
    )),
  }
}

#[derive(Clone, Debug, PartialEq)]
enum Word {
  Name(String),
  Text(String),
  Number(String),
  Sign(&'static str),
}

impl Word {
  fn show(&self) -> String {
    match self {
      Self::Name(text) | Self::Number(text) => text.clone(),
      Self::Text(text) => format!("{text:?}"),
      Self::Sign(sign) => (*sign).to_owned(),
    }
  }
}

/// Longer signs first.
const SIGNS: [&str; 15] = [
  "==", "!=", "<=", ">=", "&&", "||", "!~", "~", "!", "<", ">", "(", ")", "[", "]",
];

fn words(text: &str) -> Result<Vec<Word>, ExpressionError> {
  let mut words = Vec::new();
  let mut rest = text.trim_start();
  while let Some(first) = rest.chars().next() {
    let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    if let Some(sign) = SIGNS.iter().find(|sign| rest.starts_with(**sign)) {
      words.push(Word::Sign(sign));
      rest = rest.strip_prefix(sign).unwrap_or_default();
    } else if first == ',' {
      words.push(Word::Sign(","));
      rest = rest.strip_prefix(',').unwrap_or_default();
    } else if first == '"' || first == '\'' {
      let (text, after) = quoted(rest, first)?;
      words.push(Word::Text(text));
      rest = after;
    } else if is_name(first) {
      let end = rest.find(|c| !is_name(c)).unwrap_or(rest.len());
      let (word, after) = rest.split_at(end);
      let word = word.to_owned();
      let is_number = word.parse::<f64>().is_ok() && !first.is_ascii_alphabetic();
      words.push(if is_number {
        Word::Number(word)
      } else {
        Word::Name(word)
      });
      rest = after;
    } else {
      let hint = if first == '=' {
        ", for the same write =="
      } else {
        ""
      };
      return wrong(format!("{first:?} has no meaning here{hint}"));
    }
    rest = rest.trim_start();
  }
  Ok(words)
}

/// The text between two quotes, and what follows. `\"` stands for the quote, and every other `\`
/// for itself, because regular expressions are full of them.
fn quoted(text: &str, quote: char) -> Result<(String, &str), ExpressionError> {
  let mut value = String::new();
  let mut letters = text.char_indices().skip(1).peekable();
  while let Some((at, letter)) = letters.next() {
    if letter == '\\' && letters.peek().is_some_and(|(_, next)| *next == quote) {
      value.push(quote);
      letters.next();
    } else if letter == quote {
      let rest = text.get(at + quote.len_utf8()..).unwrap_or_default();
      return Ok((value, rest));
    } else {
      value.push(letter);
    }
  }
  wrong(format!("the text {text} isn't closed"))
}

struct Parser {
  words: Vec<Word>,
  at: usize,
}

impl Parser {
  fn peek(&self) -> Option<&Word> {
    self.words.get(self.at)
  }

  fn next(&mut self) -> Option<Word> {
    let word = self.peek().cloned();
    self.at += 1;
    word
  }

  /// Takes the next word if it is this sign or this name.
  fn take(&mut self, wanted: &str) -> bool {
    let is_it = match self.peek() {
      Some(Word::Sign(sign)) => *sign == wanted,
      Some(Word::Name(name)) => name == wanted,
      _ => false,
    };
    if is_it {
      self.at += 1;
    }
    is_it
  }

  fn expect(&mut self, sign: &str) -> Result<(), ExpressionError> {
    if self.take(sign) {
      return Ok(());
    }
    match self.peek() {
      Some(word) => wrong(format!("expected {sign} before {}", word.show())),
      None => wrong(format!("expected {sign} at the end")),
    }
  }

  fn any(&mut self, depth: usize) -> Result<Test, ExpressionError> {
    let first = self.all(depth)?;
    let mut tests = vec![first];
    while self.take("||") || self.take("or") {
      tests.push(self.all(depth)?);
    }
    Ok(one_or(tests, Test::Any))
  }

  fn all(&mut self, depth: usize) -> Result<Test, ExpressionError> {
    let first = self.one(depth)?;
    let mut tests = vec![first];
    while self.take("&&") || self.take("and") {
      tests.push(self.one(depth)?);
    }
    Ok(one_or(tests, Test::All))
  }

  fn one(&mut self, depth: usize) -> Result<Test, ExpressionError> {
    if depth > DEEPEST {
      return wrong("too many brackets inside each other");
    }
    if self.take("!") || self.take("not") {
      return Ok(Test::Not(Box::new(self.one(depth + 1)?)));
    }
    if self.take("(") {
      let test = self.any(depth + 1)?;
      self.expect(")")?;
      return Ok(test);
    }
    match self.next() {
      Some(Word::Name(name)) => self.about(Field::parse(&name)?),
      Some(word) => wrong(format!("expected the name of a value, not {}", word.show())),
      None => wrong("the condition ends too early"),
    }
  }

  /// What is said about a field.
  fn about(&mut self, field: Field) -> Result<Test, ExpressionError> {
    let not = |test| Test::Not(Box::new(test));
    let order = [
      ("<", Order::Less),
      ("<=", Order::LessOrSame),
      (">", Order::More),
      (">=", Order::MoreOrSame),
    ];
    if let Some((_, order)) = order.into_iter().find(|(sign, _)| self.take(sign)) {
      return Ok(Test::Number(field, order, self.number()?));
    }
    if self.take("==") {
      return self.is(field);
    }
    if self.take("!=") {
      return self.is(field).map(not);
    }
    if self.take("in") {
      return self.one_of(field);
    }
    if self.take("not") {
      self.expect("in")?;
      return self.one_of(field).map(not);
    }
    if self.take("~") {
      return self.matches(field);
    }
    if self.take("!~") {
      return self.matches(field).map(not);
    }
    if self.take("starts_with") {
      return Ok(Test::StartsWith(field, self.text()?));
    }
    if self.take("ends_with") {
      return Ok(Test::EndsWith(field, self.text()?));
    }
    if self.take("contains") {
      return Ok(Test::Contains(field, self.text()?));
    }
    match self.peek() {
      Some(Word::Name(word)) if !["and", "or"].contains(&word.as_str()) => wrong(format!(
        "there is no comparison {word:?}. There are ==, !=, ~, !~, <, <=, >, >=, in, not in, \
         starts_with, ends_with and contains"
      )),
      _ => Ok(Test::Has(field)),
    }
  }

  fn is(&mut self, field: Field) -> Result<Test, ExpressionError> {
    let value = self.value()?;
    if field.is_address() {
      return Ok(Test::Within(field, vec![network(&value)?]));
    }
    Ok(Test::Is(field, value))
  }

  fn one_of(&mut self, field: Field) -> Result<Test, ExpressionError> {
    self.expect("[")?;
    let mut values = Vec::new();
    while !self.take("]") {
      values.push(self.value()?);
      if !self.take(",") {
        self.expect("]")?;
        break;
      }
    }
    if values.is_empty() {
      return wrong("a list needs at least one value");
    }
    if field.is_address() {
      let networks = values.iter().map(|text| network(text));
      return Ok(Test::Within(field, networks.collect::<Result<_, _>>()?));
    }
    Ok(Test::OneOf(field, values))
  }

  fn matches(&mut self, field: Field) -> Result<Test, ExpressionError> {
    let text = self.text()?;
    Ok(Test::Matches(field, RegularExpression::parse(&text)?.0))
  }

  fn text(&mut self) -> Result<String, ExpressionError> {
    match self.next() {
      Some(Word::Text(text)) => Ok(text),
      Some(word) => wrong(format!("expected a text in quotes, not {}", word.show())),
      None => wrong("the condition ends too early"),
    }
  }

  fn number(&mut self) -> Result<f64, ExpressionError> {
    match self.next() {
      Some(Word::Number(text)) => text
        .parse()
        .map_err(|_| ExpressionError(format!("{text} is not a number"))),
      Some(word) => wrong(format!("expected a number, not {}", word.show())),
      None => wrong("the condition ends too early"),
    }
  }

  fn value(&mut self) -> Result<String, ExpressionError> {
    match self.next() {
      Some(Word::Text(text) | Word::Number(text)) => Ok(text),
      Some(word) => wrong(format!("expected a text in quotes, not {}", word.show())),
      None => wrong("the condition ends too early"),
    }
  }
}

fn network(text: &str) -> Result<Network, ExpressionError> {
  Network::parse(text)
    .ok_or_else(|| ExpressionError(format!("{text:?} is not an address or a network")))
}

fn one_or(mut tests: Vec<Test>, many: fn(Vec<Test>) -> Test) -> Test {
  match (tests.pop(), tests.is_empty()) {
    (Some(only), true) => only,
    (Some(last), false) => {
      tests.push(last);
      many(tests)
    }
    (None, _) => many(tests),
  }
}
