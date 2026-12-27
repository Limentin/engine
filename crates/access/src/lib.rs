//! Who may come in, and with what the gateway gets in elsewhere.

mod all;
mod api_keys;
mod browser;
mod credentials;
mod held;
mod jwt;
mod keys;
mod links;
mod passwords;
mod proof;
mod provider;
mod sessions;
mod sign_in;
mod tokens;
mod web;

pub use all::{Access, Counts, News, Part};
pub use api_keys::{ApiKeys, Holder, Left, add_api_key, new_api_key};
pub use browser::{CorsAnswer, cors, is_from_here};
pub use credentials::Credentials;
pub use jwt::{Refusal, name_in};
pub use links::{BadLink, check_link, sign_link};
pub use passwords::Passwords;
pub use proof::Shown;
pub use provider::{NotGood, read_secret};
pub use sessions::{SessionNews, Sessions, Who};
pub use sign_in::{Go, Here, NoEntry, SignIn};
pub use tokens::{Good, TokenCheck};
pub use web::{AnyWeb, Asking, Web};
