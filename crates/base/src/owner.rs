use std::fs::File;
use std::os::unix::fs::{MetadataExt, fchown};
use std::path::Path;

/// Root has written a file for the gateway, but it is the user of the gateway who has to read it,
/// and sometimes to change it. That user owns the folder.
///
/// It takes the open file and not only its name: whoever owns the folder could put a link to
/// another file there in the meantime, and would be given that one.
pub fn give_to_the_owner_of_the_folder(file: &File, name: &Path) {
  let folder = name
    .parent()
    .filter(|folder| !folder.as_os_str().is_empty());
  if let Ok(folder) = std::fs::metadata(folder.unwrap_or(Path::new("."))) {
    // Only root may, and nobody else needs it.
    let _ = fchown(file, Some(folder.uid()), Some(folder.gid()));
  }
}
