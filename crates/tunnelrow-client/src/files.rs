//! Finding the files of a service: one file, a folder, a zip, or standard input.

use anyhow::{Context, bail};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use tunnelrow_core::import::LARGEST_FILE;
use tunnelrow_core::profile::MOST_VPNS;
use tunnelrow_core::text::shown;
use zeroize::Zeroizing;

/// Keys, certificates and lists of revoked ones in an archive.
const LARGEST_KEY: usize = 1 << 16;
const LARGEST_ZIP: usize = 64 << 20;
const MOST_ENTRIES: usize = 10_000;

/// What a file is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    WireGuard,
    OpenVpn,
}

/// One file, with the name it is known by.
pub struct Found {
    pub name: String,
    pub form: Form,
    pub bytes: Zeroizing<Vec<u8>>,
    /// The directory of the archive that it is in.
    pub place: String,
}

/// Files, and the names of those that are of another kind.
#[derive(Default)]
pub struct Files {
    pub found: Vec<Found>,
    pub others: Vec<String>,
    beside: Beside,
}

/// Where keys and certificates are that a file names but does not hold.
#[derive(Default)]
enum Beside {
    #[default]
    Nowhere,
    Folder(PathBuf),
    /// Those of an archive, by their whole name.
    Archive(BTreeMap<String, Zeroizing<Vec<u8>>>),
}

impl Files {
    /// One file that came without a place, such as one that was pasted.
    pub fn alone(name: String, bytes: Zeroizing<Vec<u8>>) -> Self {
        let found = Found {
            name,
            form: Form::of(&bytes),
            bytes,
            place: String::new(),
        };
        Self {
            found: vec![found],
            ..Self::default()
        }
    }

    /// A key or certificate next to one of the files. Never anything else, and never from another place.
    pub fn beside(&self, found: &Found, name: &str) -> Option<Zeroizing<Vec<u8>>> {
        if !is_key(name) || name.contains(['/', '\\']) {
            return None;
        }
        match &self.beside {
            Beside::Nowhere => None,
            Beside::Folder(folder) => {
                let path = folder.join(name);
                let kind = fs::symlink_metadata(&path).ok()?;
                if !kind.is_file() {
                    return None;
                }
                limited(fs::File::open(path).ok()?, LARGEST_FILE, name).ok()
            }
            Beside::Archive(files) => files.get(&format!("{}{name}", found.place)).cloned(),
        }
    }
}

fn is_key(name: &str) -> bool {
    let end = name.to_ascii_lowercase();
    [".ca", ".cer", ".crl", ".crt", ".key", ".pem"]
        .iter()
        .any(|known| end.ends_with(known))
}

/// The directory in the name of a file, with its last stroke.
fn directory(name: &str) -> String {
    name.rfind('/').map_or("", |at| &name[..=at]).to_owned()
}

fn stem(path: &str) -> String {
    let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
    file.rsplit_once('.')
        .map_or(file, |(stem, _)| stem)
        .to_owned()
}

fn limited(from: impl Read, most: usize, what: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    from.take(most as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| shown(what))?;
    if bytes.len() > most {
        bail!("{} is larger than {most} bytes", shown(what));
    }
    Ok(bytes)
}

fn wanted(name: &str) -> bool {
    let end = name.to_ascii_lowercase();
    [".conf", ".ovpn"].iter().any(|known| end.ends_with(known))
        && !stem(name).is_empty()
        && !name.contains("__MACOSX/")
}

impl Form {
    /// Files of both have the ending `.conf`, so the first line that says something decides.
    pub fn of(bytes: &[u8]) -> Self {
        let text = String::from_utf8_lossy(bytes);
        let first = text
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && !line.starts_with(['#', ';']));
        if first.is_some_and(|line| line.starts_with('[')) {
            Self::WireGuard
        } else {
            Self::OpenVpn
        }
    }
}

fn from_folder(path: &Path) -> anyhow::Result<Files> {
    let mut files = Files {
        beside: Beside::Folder(path.to_owned()),
        ..Files::default()
    };
    let mut entries: Vec<_> = fs::read_dir(path)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || entry.file_type()?.is_dir() {
            continue;
        }
        if is_key(&name) {
            continue;
        }
        if !wanted(&name) {
            files.others.push(name);
            continue;
        }
        let bytes = limited(fs::File::open(entry.path())?, LARGEST_FILE, &name)?;
        files.found.push(Found {
            name: stem(&name),
            form: Form::of(&bytes),
            bytes,
            place: String::new(),
        });
    }
    Ok(files)
}

fn from_zip(bytes: &[u8]) -> anyhow::Result<Files> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).context("this zip cannot be read")?;
    if archive.len() > MOST_ENTRIES {
        bail!("this zip has more than {MOST_ENTRIES} files");
    }
    let mut files = Files::default();
    let mut keys = BTreeMap::new();
    for at in 0..archive.len() {
        let entry = archive.by_index(at).context("this zip cannot be read")?;
        if entry.is_dir() {
            continue;
        }
        let name = entry
            .name()
            .context("this zip cannot be read")?
            .into_owned();
        if is_key(&name) && keys.len() < MOST_VPNS {
            let bytes = limited(entry, LARGEST_KEY, &name)?;
            keys.insert(name, bytes);
            continue;
        }
        if !wanted(&name) {
            files.others.push(name);
            continue;
        }
        if files.found.len() >= MOST_VPNS {
            bail!("this zip has more than {MOST_VPNS} VPNs");
        }
        let bytes = limited(entry, LARGEST_FILE, &name)?;
        files.found.push(Found {
            name: stem(&name),
            form: Form::of(&bytes),
            bytes,
            place: directory(&name),
        });
    }
    files.beside = Beside::Archive(keys);
    Ok(files)
}

/// Reads what is at a path. `-` is standard input. Nothing is unpacked to disk.
pub fn read(path: &str) -> anyhow::Result<Files> {
    if path == "-" {
        let bytes = limited(std::io::stdin().lock(), LARGEST_FILE, "standard input")?;
        return Ok(Files::alone(String::new(), bytes));
    }
    let place = Path::new(path);
    let kind = fs::metadata(place).with_context(|| shown(path))?;
    if kind.is_dir() {
        return from_folder(place);
    }
    if !kind.is_file() {
        bail!("{} is not a file", shown(path));
    }
    let bytes = limited(
        fs::File::open(place).with_context(|| shown(path))?,
        LARGEST_ZIP,
        path,
    )?;
    if bytes.starts_with(b"PK\x03\x04") {
        return from_zip(&bytes);
    }
    Ok(Files {
        found: vec![Found {
            name: stem(path),
            form: Form::of(&bytes),
            bytes,
            place: String::new(),
        }],
        beside: place
            .parent()
            .map_or(Beside::Nowhere, |folder| Beside::Folder(folder.to_owned())),
        ..Files::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in files {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn finds_the_files_in_a_zip() {
        let bytes = zip(&[
            ("configs/nl-1.conf", b"a"),
            ("../../etc/de.conf", b"b"),
            ("readme.txt", b""),
            ("__MACOSX/._x.conf", b""),
        ]);
        let files = from_zip(&bytes).unwrap();
        assert_eq!(
            files
                .found
                .iter()
                .map(|found| found.name.as_str())
                .collect::<Vec<_>>(),
            ["nl-1", "de"]
        );
        assert_eq!(files.others, ["readme.txt", "__MACOSX/._x.conf"]);
    }

    #[test]
    fn only_keys_from_the_same_place_belong_to_a_file() {
        let place = tempfile::tempdir().unwrap();
        for name in ["a.ovpn", "ca.crt", "passwords.txt"] {
            fs::write(place.path().join(name), "client").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", place.path().join("link.key")).unwrap();
        let folder = read(place.path().to_str().unwrap()).unwrap();
        let file = read(place.path().join("a.ovpn").to_str().unwrap()).unwrap();
        for files in [folder, file] {
            let has = |name| files.beside(&files.found[0], name).is_some();
            assert!(has("ca.crt"));
            for bad in [
                "passwords.txt",
                "link.key",
                "../ca.crt",
                "none.crt",
                "/etc/ssl/cert.pem",
            ] {
                assert!(!has(bad), "{bad}");
            }
        }
        let files = from_zip(&zip(&[
            ("nl/a.ovpn", b"client"),
            ("nl/ca.crt", b"n"),
            ("de/b.ovpn", b"client"),
            ("de/ca.crt", b"d"),
        ]))
        .unwrap();
        for (found, content) in files.found.iter().zip([b"n", b"d"]) {
            assert_eq!(files.beside(found, "ca.crt").unwrap().as_slice(), content);
        }
    }

    #[test]
    fn a_file_that_unpacks_to_too_much_is_refused() {
        let bytes = zip(&[("bomb.conf", &vec![b' '; LARGEST_FILE + 1])]);
        assert!(bytes.len() < 10_000 && from_zip(&bytes).is_err());
        assert!(from_zip(b"PK\x03\x04 nothing").is_err());
    }

    #[test]
    fn finds_the_files_in_a_folder() {
        let place = tempfile::tempdir().unwrap();
        for name in ["b.conf", "a.CONF", "x.txt", ".hidden.conf"] {
            fs::write(place.path().join(name), "x").unwrap();
        }
        let files = read(place.path().to_str().unwrap()).unwrap();
        assert_eq!(
            files
                .found
                .iter()
                .map(|found| found.name.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert_eq!(files.others, ["x.txt"]);
    }
}
