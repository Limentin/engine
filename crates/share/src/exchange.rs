//! Between the parts of the gateway and what is said about them.

use std::time::Instant;

use limentin_base::Name;
use limentin_proxy::Parts;
use limentin_tls::TicketKey;

use crate::said::News;

/// What the others don't know yet, or everything they have to know who have just come. Events that
/// were only counted here aren't in that: whoever comes back counts from now on.
pub fn collect(parts: &Parts, me: &Name, everything: bool) -> Vec<News> {
  let mut news = Vec::new();
  if !everything {
    let passed = parts.limiters().news().into_iter();
    news.extend(passed.map(|(name, key, count)| News::Passed(name.to_string(), key, count)));
    let happened = parts.counts().news().into_iter();
    news.extend(happened.map(|(name, key, count)| News::Happened(name.to_string(), key, count)));
  }
  let access = parts.access().news(me, everything).into_iter();
  news.extend(access.map(News::Access));
  let budgets = parts.models().news(me, everything).into_iter();
  news.extend(budgets.map(|(ai, budget)| News::Budget(ai.to_string(), budget)));
  for (name, pool) in parts.pools().all() {
    let sticky = pool.news(everything).into_iter();
    news.extend(sticky.map(|one| News::Sticky(name.to_string(), one)));
  }
  let calls = parts.call_news(everything).into_iter();
  news.extend(calls.map(|(door, call)| News::Call(door.to_string(), call)));
  let keys = parts.tls().ticket_keys(everything).into_iter();
  news.extend(keys.map(|TicketKey { id, key, made }| News::TicketKey { id, key, made }));
  news.extend(sites(parts, me, everything));
  if everything {
    news.extend(parts.tables().changes().into_iter().map(News::Table));
  }
  news
}

/// How the sites are that this gateway speaks for, if somebody doesn't know it yet.
pub fn sites(parts: &Parts, me: &Name, everything: bool) -> Option<News> {
  let (dns, config) = (parts.dns(), parts.config());
  let sites = dns.news(config, parts.pools(), me, everything)?;
  (!sites.is_empty()).then_some(News::Sites(sites))
}

/// From now on, the parts remember what `collect` has to say.
pub fn begin(parts: &Parts) {
  parts.limiters().share();
  parts.counts().share();
}

/// Tells the parts. What they don't have, because the config is another one for a moment, is left
/// out. Returns what is for somebody else.
pub fn hear(parts: &Parts, me: &Name, news: News) -> Option<News> {
  let named = |name: &str| Name::try_from(name).ok();
  match news {
    News::Passed(name, key, count) => {
      parts
        .limiters()
        .hear(&named(&name)?, &key, count, Instant::now());
    }
    News::Happened(name, key, count) => {
      parts
        .counts()
        .hear(&named(&name)?, &key, count, Instant::now());
    }
    News::Access(news) => parts.access().hear(me, news),
    News::Budget(ai, budget) => parts.models().hear(me, &named(&ai)?, &budget),
    News::Sticky(pool, one) => parts.pools().get(&named(&pool)?)?.hear(one),
    News::Call(door, call) => parts.hear_call(&named(&door)?, call),
    News::TicketKey { id, key, made } => parts.tls().hear_ticket_key(TicketKey { id, key, made }),
    other => return Some(other),
  }
  None
}
