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

/// In two places, because the one on the disk can be lost while the system stays changed. The other one goes away
/// with the changes themselves when the machine starts again.
#[derive(Debug)]
pub struct Journal {
    places: [PathBuf; 2],
    pub changes: Changes,
    /// False when neither place has one that can be read.
    pub known: bool,
    unsaved: Option<io::Error>,
}

/// Writes a file so that it is there completely or not at all, readable for its owner only. A directory that was lost
/// is made again.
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
    let mut file = match options.open(&new) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
                .create(directory)?;
            #[cfg(not(unix))]
            fs::create_dir(directory)?;
            options.open(&new)?
        }
        file => file?,
    };
    file.write_all(text)?;
    file.sync_all()?;
    fs::rename(&new, path)?;
    #[cfg(unix)]
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

struct Damaged;

/// `None` when there is none.
fn read(path: &Path) -> Result<Option<Changes>, Damaged> {
    match fs::read(path) {
        Ok(text) => serde_json::from_slice(&text).map(Some).map_err(|_| Damaged),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Damaged),
    }
}

impl Journal {
    /// Opens the journal. One that cannot be read counts as "everything may have been changed".
    pub fn open(places: [PathBuf; 2]) -> Self {
        let [first, second] = places.each_ref().map(|path| read(path));
        let damaged = first.is_err() || second.is_err();
        let whole = matches!(first, Ok(Some(_)));
        let found = first.ok().flatten().or(second.ok().flatten());
        let known = found.is_some();
        // The next change writes both again.
        let unsaved = (!whole && (known || damaged)).then(|| io::ErrorKind::InvalidData.into());
        let mut changes = found.unwrap_or(Changes {
            firewall: damaged,
            ..Changes::default()
        });
        changes.version = VERSION;
        // The first word says which family it is about, so a rule without words is none.
        changes.rules.retain(|rule| rule.len() > 1);
        changes.routes.retain(|route| !route.is_empty());
        Self {
            places,
            changes,
            known,
            unsaved,
        }
    }

    fn save(&mut self) {
        self.unsaved = serde_json::to_vec(&self.changes)
            .map_err(io::Error::from)
            .and_then(|text| {
                let first = write_whole(&self.places[0], &text);
                let second = write_whole(&self.places[1], &text);
                first.and(second)
            })
            .err();
    }

    /// Writes a change down. When that fails it is remembered, and tried again with the next one: what protects the
    /// traffic does not wait for a disk.
    pub fn update(&mut self, change: impl FnOnce(&mut Changes)) {
        let before = self.changes.clone();
        change(&mut self.changes);
        if self.changes != before || self.unsaved.is_some() {
            self.save();
        }
    }

    /// Fails when the last change could not be written down.
    pub fn check(&mut self) -> io::Result<()> {
        if self.unsaved.is_some() {
            self.save();
        }
        self.unsaved.take().map_or(Ok(()), Err)
    }

    /// Forgets everything, once nothing is changed any more. A disk without room still lets a file be removed.
    pub fn clear(&mut self) -> io::Result<()> {
        self.changes = Changes {
            version: VERSION,
            ..Changes::default()
        };
        self.save();
        if self.unsaved.take().is_none() {
            return Ok(());
        }
        for path in &self.places {
            match fs::remove_file(path) {
                Err(error)
                    if !matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Err(error);
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remembers_across_a_crash() {
        let place = tempfile::tempdir().unwrap();
        let places = ["disk/changes.json", "run/changes.json"].map(|name| place.path().join(name));
        let open = || Journal::open(places.clone());
        assert!(!open().known && !open().changes.firewall);
        let mut journal = open();
        journal.update(|changes| changes.token = Some("7".into()));
        journal.check().unwrap();
        for lost in &places {
            fs::write(lost, "{ cut off").unwrap();
            assert!(open().known);
            assert_eq!(open().changes, journal.changes);
            fs::remove_file(lost).unwrap();
            assert_eq!(open().changes, journal.changes);
            journal.save();
        }
        fs::remove_file(&places[1]).unwrap();
        fs::write(&places[0], "{ cut off").unwrap();
        assert!(open().changes.firewall && !open().known);
    }

    #[test]
    fn odd_entries_are_passed_over() {
        let place = tempfile::tempdir().unwrap();
        let places = ["a", "b"].map(|name| place.path().join(name));
        fs::write(
            &places[0],
            r#"{"version":1,"interface":null,"rules":[[],["-4"]],"routes":[[]]}"#,
        )
        .unwrap();
        let journal = Journal::open(places);
        assert!(
            journal.known && journal.changes.rules.is_empty() && journal.changes.routes.is_empty()
        );
    }

    #[test]
    fn it_is_empty_or_gone_when_nothing_is_changed_any_more() {
        let place = tempfile::tempdir().unwrap();
        let file = place.path().join("file");
        fs::write(&file, "").unwrap();
        for first in [file.join("a"), place.path().join("lost/a")] {
            let places = [first, place.path().join("b")];
            let mut journal = Journal::open(places.clone());
            journal.update(|changes| changes.firewall = true);
            assert!(Journal::open(places.clone()).changes.firewall);
            journal.clear().unwrap();
            // The first place is still no place for a file, so only the second one is asked.
            let [_, second] = places;
            assert!(
                !Journal::open([place.path().join("none"), second])
                    .changes
                    .firewall
            );
        }
    }

    #[test]
    fn a_disk_that_takes_nothing_does_not_stop_the_rest() {
        let place = tempfile::tempdir().unwrap();
        let file = place.path().join("file");
        fs::write(&file, "").unwrap();
        let mut journal = Journal::open([file.join("a"), place.path().join("b")]);
        journal.update(|changes| changes.firewall = true);
        assert!(journal.changes.firewall);
        journal.check().unwrap_err();
        assert!(
            Journal::open([place.path().join("c"), place.path().join("b")])
                .changes
                .firewall
        );
    }
}
