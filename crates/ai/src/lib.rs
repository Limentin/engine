//! What programs and AI models say to each other: which model is asked, how many tokens an answer
//! has, the same conversation in the words of another provider, and which model server does the
//! work soonest. All of it is decisions about bytes, and nothing here talks to anybody.

mod answer;
mod api;
mod events;
mod load;
mod mcp;
mod object;
mod picker;
mod prefix;
mod request;
mod said;
mod tokens;

pub use answer::{Stream, translate_answer, translate_error};
pub use api::{Api, Speaks};
pub use events::{Event, Events};
pub use load::{Busy, Load, score};
pub use mcp::{Call, Kinds, Refusal, ToolList, Tools, call_of, refuse_call};
pub use object::Object;
pub use picker::{
  HeaderChanges, Hearing, PICKED, PICKER_PATH, Verdict, tell_answer, tell_answer_body,
  tell_request, tell_request_body,
};
pub use prefix::{Blocks, Prefixes};
pub use request::{Translated, translate_request};
pub use said::{Said, listen};
pub use tokens::{Price, Tokens, estimate};
