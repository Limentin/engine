//! Which group a device is in, and the rights that this gives it.

use std::borrow::Cow;
use std::cell::Cell;
use std::sync::Arc;

use limentin_config::{Field, MqttGroup, Template};
use limentin_expression::{Facts, Found};
use limentin_mqtt::{Filter, Rights, is_literal};

/// The first group that wants the device.
pub fn find<'a>(groups: &'a [MqttGroup], facts: &impl Facts) -> Option<&'a MqttGroup> {
  let wants = |group: &&MqttGroup| {
    let when = group.when.as_ref();
    when.is_none_or(|when| when.holds(facts, &mut Found::default()))
  };
  groups.iter().find(wants)
}

pub fn rights(group: &MqttGroup, facts: &impl Facts) -> Rights {
  let fill = |all: Option<&Vec<Template>>| {
    let fill = |all: &Vec<Template>| -> Arc<[Filter]> {
      all.iter().filter_map(|one| fill_in(one, facts)).collect()
    };
    all.map(fill)
  };
  Rights {
    publish: fill(group.publish.as_ref()),
    subscribe: fill(group.subscribe.as_ref()),
  }
}

/// A device that calls itself `+` must not get the topics of all others. So whatever isn't the name
/// of exactly one level gives no right at all.
fn fill_in(template: &Template, facts: &impl Facts) -> Option<Filter> {
  let strict = Strict {
    facts,
    is_bad: Cell::new(false),
  };
  let found = Found::default();
  let text = template.fill(&strict, &found);
  let filter = Filter::read(&text);
  filter.filter(|_| !strict.is_bad.get())
}

struct Strict<'a, F> {
  facts: &'a F,
  is_bad: Cell<bool>,
}

impl<F: Facts> Facts for Strict<'_, F> {
  fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
    let value = self.facts.get(field).filter(|value| is_literal(value));
    if value.is_none() {
      self.is_bad.set(true);
    }
    value
  }
}

#[cfg(test)]
mod tests {
  use limentin_config::Config;

  use super::*;

  struct Named(&'static str);

  impl Facts for Named {
    fn get(&self, field: &Field) -> Option<Cow<'_, str>> {
      (*field == Field::MqttClient).then_some(Cow::Borrowed(self.0))
    }
  }

  fn groups() -> Vec<MqttGroup> {
    let config = r#"
      mqtt = [{ name = "m", listen = "127.0.0.1:1883", pool = "p", groups = [
        { name = "pumps", when = "mqtt.client ~ \"^pump\"", publish = ["${mqtt.client}/#", "all"] },
        { name = "others", publish = [], subscribe = ["${user}/#"] },
      ] }]
      pools = [{ name = "p", servers = ["127.0.0.1:1884"] }]
    "#;
    let config = Config::parse(config).expect("a good config");
    config.mqtt.first().expect("one").groups.clone()
  }

  #[test]
  fn the_first_group_that_fits_counts() {
    let groups = groups();
    let name = |client| find(&groups, &Named(client)).map(|group| group.name.as_str());
    assert_eq!(name("pump-7"), Some("pumps"));
    assert_eq!(name("fan"), Some("others"));
  }

  #[test]
  fn a_name_with_wildcards_gives_no_right() {
    let groups = groups();
    let pumps = groups.first().expect("two");
    let good = rights(pumps, &Named("pump-7"));
    assert!(good.may_publish("pump-7/a"));
    assert!(!good.may_publish("pump-8/a"));
    assert!(good.subscribe.is_none());
    for bad in ["+", "#", "", "pump-8/x", "$SYS/"] {
      let rights = rights(pumps, &Named(bad));
      assert_eq!(rights.publish.map(|all| all.len()), Some(1), "{bad}");
    }
  }

  #[test]
  fn what_nobody_knows_gives_no_right() {
    let groups = groups();
    let others = groups.last().expect("two");
    let rights = rights(others, &Named("fan"));
    assert_eq!(rights.subscribe.map(|all| all.len()), Some(0));
  }
}
