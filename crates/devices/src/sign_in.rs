//! Who a device is, as far as it can prove it.

use limentin_access::{Counts, NotGood, Shown};
use limentin_config::Mqtt;
use limentin_expression::Found;
use limentin_mqtt::{Connect, Refused};

use crate::{Rooms, Seen, Visit};

/// Checks what the device shows. Without a need to sign in, its word has to do.
pub async fn sign_in(
  config: &Mqtt,
  rooms: &dyn Rooms,
  connect: &Connect,
  visit: &mut Visit,
) -> Result<(), Refused> {
  if config.passwords.is_some() || config.tokens.is_some() {
    if connect.has_own_sign_in() {
      return Err(Refused::Method);
    }
    let password = connect.password.as_deref();
    let password = password.and_then(|password| str::from_utf8(password).ok());
    let password = password.ok_or(Refused::Login)?;
    if !has_password(config, rooms, connect, password).await {
      has_token(config, rooms, password, visit).await?;
    }
  }
  let Some(wanted) = &config.client_is else {
    return Ok(());
  };
  let seen = Seen { visit, rooms };
  let found = Found::default();
  let wanted = wanted.fill(&seen, &found);
  if wanted.is_empty() || wanted != connect.client {
    return Err(Refused::ClientName);
  }
  Ok(())
}

async fn has_password(config: &Mqtt, rooms: &dyn Rooms, connect: &Connect, password: &str) -> bool {
  let file = config.passwords.as_ref();
  let passwords = file.and_then(|file| rooms.passwords(file));
  match (passwords, &connect.user) {
    (Some(passwords), Some(user)) => passwords.check_pair(user, password).await,
    _ => false,
  }
}

/// The name in the token counts, not the one that the device sent with it.
async fn has_token(
  config: &Mqtt,
  rooms: &dyn Rooms,
  token: &str,
  visit: &mut Visit,
) -> Result<(), Refused> {
  let name = config.tokens.as_ref();
  let tokens = name.and_then(|name| rooms.access().tokens.get(name));
  let tokens = tokens.ok_or(Refused::Login)?;
  let shown = Shown {
    proof: None,
    certificate: None,
    method: "",
    address: "",
  };
  match tokens.it.check(token, &shown).await {
    Ok(good) => {
      Counts::add(&tokens.counts.good);
      visit.user = good.user;
      visit.claims = Some(good.claims);
      Ok(())
    }
    Err(NotGood::Unable(_)) => {
      Counts::add(&tokens.counts.unable);
      Err(Refused::Unavailable)
    }
    Err(NotGood::Refused(_)) => {
      Counts::add(&tokens.counts.refused);
      Err(Refused::Login)
    }
  }
}
