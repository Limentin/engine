//! Whom a limiter, a counter or a budget counts as one.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv6Addr};

use limentin_base::network_of;
use limentin_config::{Field, Template};
use limentin_expression::{Facts, Found};

/// What `by` says about a request. With IPv6, a client usually has a whole network of addresses
/// (/64) and could take a new one for each request, so the network counts instead of the address.
#[must_use]
pub fn key_of(by: &Template, facts: &impl Facts) -> String {
  by.fill(&Networks(facts), &Found::default()).into_owned()
}

struct Networks<'a, F>(&'a F);

impl<F: Facts> Facts for Networks<'_, F> {
  fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
    let value = self.0.get(field)?;
    if !matches!(field, Field::Client | Field::DnsClient) {
      return Some(value);
    }
    Some(
      match value
        .parse::<Ipv6Addr>()
        .map(|client| network_of(client.into()))
      {
        Ok(IpAddr::V6(network)) => Cow::Owned(format!("{network}/64")),
        _ => value,
      },
    )
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  struct Client(&'static str);

  impl Facts for Client {
    fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
      matches!(field, Field::Client | Field::User).then_some(Cow::Borrowed(self.0))
    }
  }

  #[test]
  fn a_network_of_ipv6_is_one_client() {
    let key = |by: &str, client| key_of(&Template::parse(by).expect("a text"), &Client(client));
    let one = key("${client}", "2001:db8:1:2:3:4:5:6");
    assert_eq!(one, "2001:db8:1:2::/64");
    assert_eq!(one, key("${client}", "2001:db8:1:2:ffff::1"));
    assert_ne!(one, key("${client}", "2001:db8:1:3:3:4:5:6"));
    assert_eq!(key("a ${client}", "192.0.2.7"), "a 192.0.2.7");
    assert_eq!(key("${user}", "2001:db8::7"), "2001:db8::7", "a name");
  }
}
