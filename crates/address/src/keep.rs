//! Keeps the addresses that this gateway has. The system forgets them by itself when nobody renews
//! them, so a gateway that crashed doesn't keep one that another gateway took.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};

use limentin_base::{Level, log};
use limentin_config::SharedAddress;

use crate::linux;

/// Until the system takes an address away. It only counts whole seconds.
const LASTS: Duration = Duration::from_secs(2);
const RENEW: Duration = Duration::from_millis(500);
/// When others hear that an address is here now, after it came. More than once, because such a
/// packet can get lost, and because the gateway before may have answered for it a little longer.
const ANNOUNCE: [Duration; 6] = [
  Duration::ZERO,
  Duration::from_millis(500),
  Duration::from_secs(1),
  Duration::from_secs(2),
  Duration::from_secs(4),
  Duration::from_secs(8),
];

enum Order {
  Has(Vec<SharedAddress>),
  /// Another process of this gateway goes on with them.
  Leave,
}

/// Has a thread of its own, so that nothing else can make it late. Dropping it gives everything
/// back.
pub struct Keeper {
  orders: Sender<Order>,
}

struct Kept {
  address: SharedAddress,
  since: Instant,
  told: usize,
  /// So that the same error isn't logged twice a second.
  trouble: String,
}

impl Keeper {
  /// # Errors
  /// When the system has no thread for it.
  pub fn new() -> std::io::Result<Self> {
    let (orders, received) = channel();
    let thread = std::thread::Builder::new().name("addresses".to_owned());
    thread.spawn(move || keep(&received))?;
    Ok(Self { orders })
  }

  /// This gateway should have these, and no others.
  pub fn has(&self, all: Vec<SharedAddress>) {
    let _ = self.orders.send(Order::Has(all));
  }

  /// Leaves the addresses for the next process, which has to renew them soon.
  pub fn leave(self) {
    let _ = self.orders.send(Order::Leave);
  }
}

fn keep(orders: &Receiver<Order>) {
  let mut kept: HashMap<IpAddr, Kept> = HashMap::new();
  loop {
    match orders.recv_timeout(RENEW) {
      Ok(Order::Has(all)) => {
        kept.retain(|_, one| {
          let stays = all.contains(&one.address);
          if !stays {
            give_back(&one.address);
          }
          stays
        });
        for address in all {
          kept.entry(address.address).or_insert_with(|| {
            log(&format!("{} is here now", address.address));
            Kept {
              address,
              since: Instant::now(),
              told: 0,
              trouble: String::new(),
            }
          });
        }
      }
      Ok(Order::Leave) => return,
      Err(RecvTimeoutError::Timeout) => {}
      Err(RecvTimeoutError::Disconnected) => {
        kept.values().for_each(|one| give_back(&one.address));
        return;
      }
    }
    kept.values_mut().for_each(renew);
  }
}

fn renew(kept: &mut Kept) {
  let next = ANNOUNCE.get(kept.told);
  let is_due = next.is_some_and(|after| kept.since.elapsed() >= *after);
  let mut done = linux::take(&kept.address, LASTS);
  if is_due {
    kept.told += 1;
    done = done.and_then(|()| linux::announce(&kept.address));
  }
  match done {
    Ok(()) => kept.trouble.clear(),
    Err(error) => {
      let text = format!(
        "{} on {}: {error}",
        kept.address.address, kept.address.interface
      );
      if text != kept.trouble {
        Level::Error.log(&text);
        kept.trouble = text;
      }
    }
  }
}

fn give_back(address: &SharedAddress) {
  match linux::give_back(address) {
    Ok(()) => log(&format!("{} is no longer here", address.address)),
    Err(error) => Level::Warning.log(&format!("{} stays a moment: {error}", address.address)),
  }
}
