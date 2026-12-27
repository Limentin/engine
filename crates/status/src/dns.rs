//! The numbers of DNS and of the sites.

use limentin_dns::{DnsStatus, SiteStatus};
use limentin_observe::Page;

#[expect(clippy::cast_precision_loss, reason = "nobody counts that far")]
pub fn tell(page: &mut Page, all: &[DnsStatus], sites: &[SiteStatus]) {
  for one in all {
    for (from, count) in &one.questions {
      let labels = [("dns", one.name.as_str()), ("from", *from)];
      let help = "Questions by where their answer came from.";
      page.add(
        "dns_questions_total",
        "counter",
        help,
        &labels,
        *count as f64,
      );
    }
  }
  for one in all {
    for (code, count) in &one.answers {
      let labels = [("dns", one.name.as_str()), ("code", code.as_str())];
      let help = "Answers by their code.";
      page.add("dns_answers_total", "counter", help, &labels, *count as f64);
    }
  }
  type Value = fn(&DnsStatus) -> f64;
  let numbers: [(&str, &str, &str, Value); 3] = [
    (
      "dns_same_refused_total",
      "counter",
      "Answers that a network wanted too often.",
      |one| one.same_refused as f64,
    ),
    (
      "dns_cache_entries",
      "gauge",
      "Answers that are kept.",
      |one| one.cache_entries as f64,
    ),
    ("dns_cache_bytes", "gauge", "What they take.", |one| {
      one.cache_bytes as f64
    }),
  ];
  for (name, kind, help, value) in numbers {
    for one in all {
      page.add(name, kind, help, &[("dns", one.name.as_str())], value(one));
    }
  }
  for site in sites {
    let is_up = f64::from(u8::from(matches!(site.state, "up" | "unknown")));
    let help = "1 if clients are sent to the site.";
    page.add(
      "site_up",
      "gauge",
      help,
      &[("site", site.name.as_str())],
      is_up,
    );
  }
}
