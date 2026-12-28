//! What was changed outside our own interface, written down before it is changed.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const VERSION: u32 = 1;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changes {
    pub version: u32,
    pub interface: Option<String>,
    /// Arguments that took back each route which does not go away with the interface.
    #[serde(default)]
    pub routes: Vec<Vec<String>>,
    #[serde(default)]
    pub firewall: bool,
    /// The rules for routing that are ours, each with its family first.
    #[serde(default)]
    pub rules: Vec<Vec<String>>,
    /// The usual rules of the packet filter as they looked after we loaded them into an empty one.
    #[serde(default)]
    pub loaded: Option<String>,
    /// What the packet filter gave for switching it on.
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub resolv: Option<Resolv>,
}

/// The file with the DNS servers, before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolv {
    pub before: String,
    pub ours: String,
}

#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    pub changes: Changes,
}

/// Writes a file so that it is there completely or not at all, readable for its owner only.
pub fn write_whole(path: &Path, text: &[u8]) -> io::Result<()> {
    let directory = path.parent().unwrap_or(Path::new("/"));
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    let new = directory.join(name);
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&new)?;
    file.write_all(text)?;
    file.sync_all()?;
    fs::rename(&new, path)?;
    #[cfg(unix)]
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

impl Journal {
    /// Opens the journal. One that cannot be read counts as "everything may have been changed".
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let everything = Changes {
            version: VERSION,
            firewall: true,
            ..Changes::default()
        };
        let changes = match fs::read(&path) {
            Ok(text) => serde_json::from_slice(&text).unwrap_or(everything),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Changes {
                version: VERSION,
                ..Changes::default()
            },
            Err(error) => return Err(error),
        };
        Ok(Self { path, changes })
    }

    /// Writes the journal down. To be called before the change itself.
    pub fn save(&self) -> io::Result<()> {
        write_whole(&self.path, &serde_json::to_vec(&self.changes)?)
    }

    pub fn update(&mut self, change: impl FnOnce(&mut Changes)) -> io::Result<()> {
        let before = self.changes.clone();
        change(&mut self.changes);
        if self.changes == before {
            Ok(())
        } else {
            self.save()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_across_a_crash() {
        let place = tempfile::tempdir().unwrap();
        let path = place.path().join("changes.json");
        let mut journal = Journal::open(path.clone()).unwrap();
        journal
            .update(|changes| changes.token = Some("7".into()))
            .unwrap();
        assert_eq!(
            Journal::open(path.clone()).unwrap().changes,
            journal.changes
        );
        fs::write(&path, "{ cut off").unwrap();
        assert!(Journal::open(path).unwrap().changes.firewall);
    }
}
