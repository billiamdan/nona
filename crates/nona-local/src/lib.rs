// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the programs `nona` and `nonad` share on one computer:
//!
//! - [`files`]: a folder that only this user can open, with small files that are replaced as a
//!   whole.
//! - [`form`]: the records in these files, in the strict form of CBOR.
//! - [`random`]: random bytes that nobody can predict.
//! - [`talk`]: what the two say to each other over a socket.
//! - [`text`]: names, and what a terminal may get to see.
//!
//! A realm has one folder ([`Place`]) with two others in it. `owner` belongs to `nona` and holds
//! the root key. `head` belongs to `nonad`. Neither program opens the files of the other one, and
//! `nona` only uses the socket there.

pub mod files;
pub mod form;
pub mod random;
mod secret;
pub mod talk;
pub mod text;

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

pub use secret::Secret;

/// What stands behind the name of the program on the command line.
pub fn words() -> Result<Vec<String>, String> {
    let words = std::env::args_os().skip(1);
    let read = |word: std::ffi::OsString| {
        let word = word.into_string();
        word.map_err(|word| format!("{word:?} is no text in UTF-8"))
    };
    words.map(read).collect()
}

/// Where a realm is on this computer.
#[derive(Debug, Clone)]
pub struct Place(PathBuf);

impl Place {
    /// The folder that was stated with `--folder`, or the one in the environment variable
    /// `NONA_FOLDER`, or `.nona` in the home folder of the user. No other user must be able to
    /// change it.
    pub fn find(stated: Option<&str>) -> Result<Self, String> {
        let from_environment = |name| std::env::var_os(name).filter(|value| !value.is_empty());
        if stated.is_some_and(str::is_empty) {
            return Err("--folder needs a folder".into());
        }
        let stated = stated.map(PathBuf::from);
        let folder = stated.or_else(|| from_environment("NONA_FOLDER").map(PathBuf::from));
        let folder =
            folder.or_else(|| Some(PathBuf::from(from_environment("HOME")?).join(".nona")));
        let folder = folder.ok_or("say where the realm is: --folder FOLDER, or NONA_FOLDER")?;
        // Whoever can change this folder can put another Head into it.
        let mode = std::fs::metadata(&folder).map_or(0, |it| it.mode());
        match mode & 0o022 {
            0 => Ok(Place(folder)),
            _ => Err(format!(
                "other users can change {}. Close it with chmod 700",
                folder.display()
            )),
        }
    }

    /// The folder of the realm.
    pub fn folder(&self) -> &Path {
        &self.0
    }

    /// The folder of the owner's program.
    pub fn owner(&self) -> PathBuf {
        self.0.join("owner")
    }

    /// The folder of the Head.
    pub fn head(&self) -> PathBuf {
        self.0.join("head")
    }

    /// The socket of the Head.
    pub fn socket(&self) -> PathBuf {
        self.head().join(talk::SOCKET)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::Place;

    #[test]
    fn nobody_else_may_change_the_folder_of_a_realm() {
        let folder = std::env::temp_dir().join(format!("nona-place-{}", std::process::id()));
        let stated = folder.to_str().unwrap();
        // It is made later, with the folders in it.
        assert!(Place::find(Some(stated)).is_ok() && Place::find(Some("")).is_err());
        std::fs::create_dir(&folder).unwrap();
        for (mode, is_good) in [(0o700, true), (0o755, true), (0o775, false), (0o777, false)] {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&folder, mode).unwrap();
            assert_eq!(Place::find(Some(stated)).is_ok(), is_good);
        }
        std::fs::remove_dir(&folder).unwrap();
    }
}
