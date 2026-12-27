//! The key of `balance = "hash"`, when the config makes it out of several values. Only those who have
//! the request know them, so they work out the key before they ask for a server.

use std::sync::Arc;

use http::Extensions;
use limentin_config::Balance;
use limentin_expression::{Facts, Found};

use crate::pool::Pool;

/// Travels with a request on its way to a pool.
#[derive(Clone)]
struct Noted(Arc<str>);

impl Pool {
  /// The key of a request or a connection. `None` when this pool doesn't need one, or when there is
  /// nothing in it.
  pub fn hash_key(&self, facts: &impl Facts) -> Option<String> {
    let Balance::HashText(text) = self.balance() else {
      return None;
    };
    let nothing = Found::default();
    let key = text.fill(facts, &nothing);
    (!key.is_empty()).then(|| key.into_owned())
  }

  /// Leaves the key with the request, and takes away the one for another pool.
  pub fn note_hash_key(&self, facts: &impl Facts, extensions: &mut Extensions) {
    extensions.remove::<Noted>();
    if let Some(key) = self.hash_key(facts) {
      extensions.insert(Noted(key.into()));
    }
  }
}

/// What [`Pool::note_hash_key`] left there.
#[must_use]
pub fn noted_hash_key(extensions: &Extensions) -> Option<&str> {
  extensions.get::<Noted>().map(|noted| &*noted.0)
}
