use std::fmt::Write;
use std::io;
use std::path::Path;
use std::time::SystemTime;

use cap_std::fs::Dir;

/// More are left out.
const MOST: usize = 10_000;

pub struct Entry {
  pub name: String,
  pub is_folder: bool,
  pub size: u64,
  pub changed: Option<SystemTime>,
}

/// What is in a folder, folders first. Names that are no text can't be in an address and are left
/// out, and so is whatever can't be opened: a link that leads out of the folder has no size here.
pub fn read(dir: &Dir, place: &Path, hidden: bool) -> io::Result<Vec<Entry>> {
  let mut entries = Vec::new();
  for entry in dir.read_dir(place)? {
    let Ok(name) = entry?.file_name().into_string() else {
      continue;
    };
    if name.starts_with('.') && !hidden {
      continue;
    }
    // Follows links, as a request for the name would.
    let Ok(about) = dir.metadata(place.join(&name)) else {
      continue;
    };
    if !about.is_dir() && !about.is_file() {
      continue;
    }
    entries.push(Entry {
      name,
      is_folder: about.is_dir(),
      size: about.len(),
      changed: about.modified().ok().map(|time| time.into_std()),
    });
    if entries.len() == MOST {
      break;
    }
  }
  entries.sort_by(|one, other| {
    let key = |entry: &Entry| (!entry.is_folder, entry.name.clone());
    key(one).cmp(&key(other))
  });
  Ok(entries)
}

fn escape(text: &str) -> String {
  let mut escaped = String::with_capacity(text.len());
  for letter in text.chars() {
    match letter {
      '&' => escaped.push_str("&amp;"),
      '<' => escaped.push_str("&lt;"),
      '>' => escaped.push_str("&gt;"),
      '"' => escaped.push_str("&quot;"),
      '\'' => escaped.push_str("&#39;"),
      letter => escaped.push(letter),
    }
  }
  escaped
}

/// A name as a part of an address.
fn encode(name: &str) -> String {
  let mut encoded = String::with_capacity(name.len());
  for byte in name.bytes() {
    if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
      encoded.push(char::from(byte));
    } else {
      let _ = write!(encoded, "%{byte:02X}");
    }
  }
  encoded
}

fn date(changed: Option<SystemTime>) -> String {
  changed.map(httpdate::fmt_http_date).unwrap_or_default()
}

pub fn html(path: &str, entries: &[Entry]) -> String {
  let title = escape(path);
  let mut page = format!(
    "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>{title}</title>\n\
     <meta name=\"viewport\" content=\"width=device-width\">\n\
     <style>body{{font-family:system-ui,sans-serif;margin:2em}}td{{padding:.2em 1.5em .2em 0}}\
     td+td{{color:#666;text-align:right}}</style></head>\n<body><h1>{title}</h1><table>\n"
  );
  if path != "/" {
    page.push_str("<tr><td><a href=\"../\">../</a></td></tr>\n");
  }
  for entry in entries {
    let slash = if entry.is_folder { "/" } else { "" };
    let size = if entry.is_folder {
      String::new()
    } else {
      entry.size.to_string()
    };
    let _ = writeln!(
      page,
      "<tr><td><a href=\"./{}{slash}\">{}{slash}</a></td><td>{size}</td><td>{}</td></tr>",
      encode(&entry.name),
      escape(&entry.name),
      date(entry.changed),
    );
  }
  page.push_str("</table></body></html>\n");
  page
}

pub fn json(entries: &[Entry]) -> String {
  let entries = entries.iter().map(|entry| {
    serde_json::json!({
      "name": entry.name,
      "type": if entry.is_folder { "directory" } else { "file" },
      "mtime": date(entry.changed),
      "size": if entry.is_folder { None } else { Some(entry.size) },
    })
  });
  serde_json::Value::Array(entries.collect()).to_string()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_name_can_not_be_code() {
    let entry = Entry {
      name: "<script>'\"&%.html".to_owned(),
      is_folder: false,
      size: 1,
      changed: None,
    };
    let page = html("/<b>/", &[entry]);
    assert!(!page.contains("<script>") && !page.contains("<b>"));
    let link =
      "<a href=\"./%3Cscript%3E%27%22%26%25.html\">&lt;script&gt;&#39;&quot;&amp;%.html</a>";
    assert!(page.contains(link), "{page}");
  }
}
