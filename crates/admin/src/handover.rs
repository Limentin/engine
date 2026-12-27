//! Replaces the program while it runs: another process takes over, and this one ends once it has
//! finished what is open.

use std::fs;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

use limentin_base::Level;
use tokio::task::spawn_blocking;
use tokio::time::timeout;

use crate::server::bind;
use crate::versions::Admin;

/// For the new process to come and get everything.
const PATIENCE: Duration = Duration::from_secs(10);

/// Opens a socket for the process that takes over, and says where it is. Like the config API, only
/// the user that runs the gateway can use it.
pub async fn offer(admin: &Arc<Admin>) -> Result<String, String> {
  let socket = admin.admin_socket().ok_or("there is no config API")?;
  let mut name = socket.file_name().unwrap_or_default().to_owned();
  name.push(".handover");
  let path = socket.with_file_name(name);
  let place = path
    .to_str()
    .ok_or("the path of the config API isn't text")?;
  let place = place.to_owned();
  let listener = bind(&path, false).await;
  let listener = listener.map_err(|error| format!("{place}: {error}"))?;
  let admin = Arc::clone(admin);
  tokio::spawn(async move {
    let came = timeout(PATIENCE, listener.accept()).await;
    let _ = fs::remove_file(&path);
    let Ok(Ok((stream, _))) = came else {
      return Level::Warning.log("nobody came to take over");
    };
    let done = match stream.into_std() {
      Ok(stream) => admin.hand_over(stream).await,
      Err(error) => Err(error.to_string()),
    };
    if let Err(error) = done {
      Level::Error.log(&format!("this process goes on: {error}"));
    }
  });
  Ok(place)
}

/// Starts the program again from its file, which may be a newer one by now, and lets it take over.
pub async fn upgrade(admin: &Arc<Admin>) -> Result<String, String> {
  let mut child = start_again()?;
  let ended = spawn_blocking(move || child.wait());
  tokio::select! {
    id = admin.succeeded() => Ok(format!("process {id} has taken over")),
    ended = ended => {
      let how = ended.map_err(|error| error.to_string())?;
      let how = how.map_err(|error| error.to_string())?;
      Err(format!("the new process has ended ({how}), its log says why, and this one goes on"))
    }
  }
}

fn start_again() -> Result<Child, String> {
  let mut arguments = std::env::args_os();
  // As it was called, because a link may lead to another version now.
  let program = arguments.next().ok_or("the program has no name")?;
  let mut command = Command::new(&program);
  command.args(arguments.filter(|one| one != "--take-over"));
  let child = command.arg("--take-over").spawn();
  child.map_err(|error| format!("{}: {error}", program.display()))
}
