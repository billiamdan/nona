// SPDX-License-Identifier: MIT OR Apache-2.0

//! A folder with small files, each of which is replaced as a whole (ADR-0046).
//!
//! After a loss of power there is always a whole file: the one from before or the new one. Whoever
//! gets `Ok` from [`Folder::replace`] knows that it is the new one.

use std::fmt;
use std::fs::{DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use crate::Secret;

/// No file here is larger. A longer one is none of ours.
const MOST: u64 = 1 << 20;
/// The file that says who uses the folder at the moment.
const LOCK: &str = "lock";
/// What stands behind the name of a file that is still being written.
const NEW: &str = "new";

/// Why a file could not be replaced or erased.
#[derive(Debug)]
pub enum Trouble {
    /// Everything is as it was before, and stays so.
    NothingChanged(io::Error),
    /// Nobody can say what will be there after a loss of power. **Then the program has to end.**
    /// When it is started again, it reads what there is, and writes that once more.
    Uncertain(io::Error),
}

impl fmt::Display for Trouble {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Trouble::NothingChanged(error) => write!(f, "it cannot be stored: {error}"),
            Trouble::Uncertain(error) => write!(f, "nobody knows whether it is stored: {error}"),
        }
    }
}

impl std::error::Error for Trouble {}

/// A folder that only this user can open, and that belongs to one program at a time.
///
/// A name can have a folder in front, such as `nodes/lamp`.
#[derive(Debug)]
pub struct Folder {
    path: PathBuf,
    /// The system gives it back when the program ends, however that happens.
    _lock: File,
}

impl Folder {
    /// Opens it, with these folders in it, and makes what is not there yet.
    pub fn open(path: &Path, inside: &[&str]) -> Result<Self, String> {
        for folder in std::iter::once(path.to_owned()).chain(inside.iter().map(|it| path.join(it)))
        {
            private_folder(&folder)?;
        }
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path.join(LOCK));
        let lock = lock.map_err(|error| format!("{}: {error}", path.display()))?;
        match lock.try_lock() {
            Ok(()) => Ok(Folder {
                path: path.to_owned(),
                _lock: lock,
            }),
            Err(TryLockError::WouldBlock) => Err(format!(
                "{} is in use: this program is running already",
                path.display()
            )),
            Err(TryLockError::Error(error)) => Err(format!("{}: {error}", path.display())),
        }
    }

    /// Where it is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// What is in this file, or `None` if there is none.
    pub fn read(&self, name: &str) -> io::Result<Option<Secret>> {
        let mut file = match File::open(self.path.join(name)) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let size = file.metadata()?.len();
        if size > MOST {
            return Err(io::Error::new(ErrorKind::InvalidData, "it is too long"));
        }
        // As much space as it needs, so that it does not move and leave a copy behind.
        let mut content = Secret::new(size as usize);
        file.read_exact(&mut content)?;
        Ok(Some(content))
    }

    /// Puts this into the file, in the place of what was there before. It is on the disk when this
    /// returns `Ok`.
    pub fn replace(&self, name: &str, content: &[u8]) -> Result<(), Trouble> {
        let path = self.path.join(name);
        let new = path.with_added_extension(NEW);
        // This comes first, because the system may not open another file at the end.
        let folder = folder_of(&path).map_err(Trouble::NothingChanged)?;
        write(&new, content)
            .and_then(|()| std::fs::rename(&new, &path))
            .map_err(Trouble::NothingChanged)?;
        // The new name has to be on the disk, too.
        folder.sync_all().map_err(Trouble::Uncertain)
    }

    /// Erases the file. It is no trouble if there is none. What was in it can still lie somewhere
    /// on the disk (open question 43).
    pub fn erase(&self, name: &str) -> Result<(), Trouble> {
        let path = self.path.join(name);
        let folder = folder_of(&path).map_err(Trouble::NothingChanged)?;
        // One that was still being written can hold the same.
        for path in [path.with_added_extension(NEW), path.clone()] {
            match std::fs::remove_file(&path) {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    return Err(Trouble::NothingChanged(error));
                }
                _ => {}
            }
        }
        folder.sync_all().map_err(Trouble::Uncertain)
    }

    /// The names of all files in one of its folders, in the order of the alphabet.
    pub fn names(&self, folder: &str) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(self.path.join(folder))? {
            let name = entry?.file_name();
            // Somebody else has put a file there if this is no text or begins with a point, as the
            // one that the Finder leaves in a folder.
            if let Some(name) = name.to_str()
                && !name.contains('.')
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// Gives a file another name, in the place of what has that name now. As with
    /// [`Folder::append`], a loss of power can take this back.
    pub fn rename(&self, name: &str, other: &str) -> io::Result<()> {
        std::fs::rename(self.path.join(name), self.path.join(other))
    }

    /// Opens a file to which one line after the other is added. This is for what nothing relies on:
    /// after a loss of power the last lines can be gone.
    pub fn append(&self, name: &str) -> io::Result<File> {
        let mut options = OpenOptions::new();
        options.append(true).create(true).mode(0o600);
        options.open(self.path.join(name))
    }
}

/// Makes a folder that only this user can open, or looks at its mode whether it is one (ADR-0046).
fn private_folder(path: &Path) -> Result<(), String> {
    let mut builder = DirBuilder::new();
    let made = builder.mode(0o700).recursive(true).create(path);
    let mode = made.and_then(|()| Ok(std::fs::metadata(path)?.mode()));
    match mode {
        Ok(mode) if mode & 0o077 == 0 => Ok(()),
        Ok(_) => Err(format!(
            "other users can open {}, and there will be keys in it. Close it with chmod 700",
            path.display()
        )),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn write(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    let mut file = options.open(path)?;
    file.write_all(content)?;
    // On macOS this also empties the memory of the disk itself.
    file.sync_all()
}

fn folder_of(path: &Path) -> io::Result<File> {
    File::open(path.parent().unwrap_or(Path::new(".")))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::{Folder, Trouble};

    /// A folder for one test that goes away with it.
    struct Place(std::path::PathBuf);

    impl Place {
        fn new(name: &str) -> Self {
            let name = format!("nona-files-{}-{name}", std::process::id());
            Place(std::env::temp_dir().join(name))
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_file_is_replaced_as_a_whole() {
        let place = Place::new("replace");
        let folder = Folder::open(&place.0, &["keys"]).unwrap();
        assert!(folder.read("keys/a").unwrap().is_none());
        for content in [&b"the first one"[..], b"2", b""] {
            folder.replace("keys/a", content).unwrap();
            assert_eq!(folder.read("keys/a").unwrap().unwrap()[..], *content);
        }
        folder.replace("keys/b", b"x").unwrap();
        // The power has failed while this was being written.
        std::fs::write(place.0.join("keys/c.new"), b"hal").unwrap();
        assert_eq!(folder.names("keys").unwrap(), ["a", "b"]);
        assert!(folder.read("keys/c").unwrap().is_none());

        folder.erase("keys/a").unwrap();
        folder.erase("keys/a").unwrap();
        folder.erase("keys/c").unwrap();
        assert_eq!(folder.names("keys").unwrap(), ["b"]);
        assert!(!place.0.join("keys/c.new").exists());
    }

    #[test]
    fn nobody_else_can_open_anything() {
        let place = Place::new("private");
        let folder = Folder::open(&place.0, &["keys"]).unwrap();
        folder.replace("keys/a", b"secret").unwrap();
        folder.append("log").unwrap();
        for (name, mode) in [
            ("", 0o700),
            ("keys", 0o700),
            ("keys/a", 0o600),
            ("log", 0o600),
        ] {
            let metadata = std::fs::metadata(place.0.join(name)).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, mode, "{name}");
        }
        drop(folder);
        // Somebody has opened it for others.
        let open = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(place.0.join("keys"), open).unwrap();
        let error = Folder::open(&place.0, &["keys"]).unwrap_err();
        assert!(error.contains("chmod 700"), "{error}");
    }

    #[test]
    fn it_belongs_to_one_at_a_time() {
        let place = Place::new("lock");
        let first = Folder::open(&place.0, &[]).unwrap();
        let error = Folder::open(&place.0, &[]).unwrap_err();
        assert!(error.contains("running already"), "{error}");
        drop(first);
        Folder::open(&place.0, &[]).unwrap();
    }

    #[test]
    fn a_write_that_fails_changes_nothing() {
        let place = Place::new("fails");
        let folder = Folder::open(&place.0, &["keys"]).unwrap();
        folder.replace("keys/a", b"before").unwrap();
        // There is something in the way of the new file.
        std::fs::create_dir(place.0.join("keys/a.new")).unwrap();
        let trouble = folder.replace("keys/a", b"after").unwrap_err();
        assert!(matches!(trouble, Trouble::NothingChanged(_)), "{trouble}");
        assert_eq!(folder.read("keys/a").unwrap().unwrap()[..], *b"before");
    }
}
