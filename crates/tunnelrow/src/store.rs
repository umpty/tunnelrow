//! The profiles, the settings and what is switched on, as the service keeps them.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use tunnelrow_core::profile::{MOST_VPNS, Profile, Secrets};
use tunnelrow_core::settings::{BadSettings, Settings, Target};
use tunnelrow_core::text::Name;
use tunnelrow_system::journal::write_whole;
use zeroize::Zeroizing;

const VERSION: u32 = 1;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Kept {
    version: u32,
    profiles: Vec<Profile>,
    settings: Settings,
    on: Vec<Name>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum StoreError {
    #[error("{0}: {1}")]
    File(String, io::Error),
    #[error("{0} was written by a newer version of tunnelrow")]
    Newer(String),
    #[error("{0} is damaged: {1}")]
    Damaged(String, serde_json::Error),
    #[error("there is already something called {0}")]
    Taken(Name),
    #[error("there is no VPN or chain called {0}")]
    Unknown(Name),
    #[error("{0} is used by {1}")]
    Used(Name, String),
    #[error("{0} is switched on")]
    On(Name),
    #[error("there are {MOST_VPNS} VPNs already")]
    Full,
    #[error("the keys do not belong to this VPN")]
    Keys,
    #[error(transparent)]
    Settings(#[from] BadSettings),
}

pub(crate) struct Store {
    directory: PathBuf,
    kept: Kept,
    keys: BTreeMap<Name, Secrets>,
    /// Counts the changes of the settings, so that two windows do not overwrite each other.
    pub(crate) changes: u64,
}

fn read(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(StoreError::File(path.display().to_string(), error)),
    }
}

impl Store {
    pub(crate) fn open(directory: PathBuf) -> Result<Self, StoreError> {
        let path = directory.join("state.json");
        let damaged = |error| StoreError::Damaged(path.display().to_string(), error);
        let kept = match read(&path)? {
            None => Kept {
                version: VERSION,
                ..Kept::default()
            },
            Some(bytes) => {
                let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(damaged)?;
                if value.get("version").and_then(serde_json::Value::as_u64) > Some(VERSION.into()) {
                    return Err(StoreError::Newer(path.display().to_string()));
                }
                serde_json::from_value(value).map_err(damaged)?
            }
        };
        let path = directory.join("keys.json");
        let keys = match read(&path)? {
            None => BTreeMap::new(),
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| StoreError::Damaged(path.display().to_string(), error))?,
        };
        Ok(Self {
            directory,
            kept,
            keys,
            changes: 0,
        })
    }

    fn save(&mut self, kept: Kept) -> Result<(), StoreError> {
        let path = self.directory.join("state.json");
        let failed = |error| StoreError::File(path.display().to_string(), error);
        let text = serde_json::to_vec_pretty(&kept).map_err(|error| failed(error.into()))?;
        write_whole(&path, &text).map_err(failed)?;
        self.kept = kept;
        self.changes += 1;
        Ok(())
    }

    fn save_keys(&mut self, keys: BTreeMap<Name, Secrets>) -> Result<(), StoreError> {
        let path = self.directory.join("keys.json");
        let failed = |error| StoreError::File(path.display().to_string(), error);
        let text = Zeroizing::new(serde_json::to_vec(&keys).map_err(|error| failed(error.into()))?);
        write_whole(&path, &text).map_err(failed)?;
        self.keys = keys;
        Ok(())
    }

    pub(crate) fn profiles(&self) -> &[Profile] {
        &self.kept.profiles
    }

    pub(crate) fn settings(&self) -> &Settings {
        &self.kept.settings
    }

    pub(crate) fn on(&self) -> &[Name] {
        &self.kept.on
    }

    pub(crate) fn profile(&self, name: &Name) -> Option<&Profile> {
        self.kept
            .profiles
            .iter()
            .find(|profile| profile.name == *name)
    }

    pub(crate) fn secrets(&self, name: &Name) -> Option<&Secrets> {
        self.keys.get(name)
    }

    /// The VPNs behind a name, from here outwards.
    pub(crate) fn hops(&self, name: &Name) -> Option<Vec<Name>> {
        if self.profile(name).is_some() {
            return Some(vec![name.clone()]);
        }
        self.kept
            .settings
            .chains
            .iter()
            .find(|chain| chain.name == *name)
            .map(|chain| chain.hops.clone())
    }

    fn runs(&self, name: &Name) -> bool {
        self.kept
            .on
            .iter()
            .any(|on| self.hops(on).is_some_and(|hops| hops.contains(name)))
    }

    pub(crate) fn add(
        &mut self,
        profile: Profile,
        secrets: Secrets,
        replace: bool,
    ) -> Result<(), StoreError> {
        profile.fits(&secrets).map_err(|_| StoreError::Keys)?;
        let mut kept = self.kept.clone();
        let same = kept
            .profiles
            .iter()
            .position(|other| other.name == profile.name);
        let near = kept
            .profiles
            .iter()
            .map(|other| &other.name)
            .chain(kept.settings.chains.iter().map(|chain| &chain.name));
        if same.is_none() && near.into_iter().any(|name| name.same(&profile.name))
            || same.is_some() && !replace
        {
            return Err(StoreError::Taken(profile.name));
        }
        if same.is_some() && self.runs(&profile.name) {
            return Err(StoreError::On(profile.name));
        }
        if same.is_none() && kept.profiles.len() >= MOST_VPNS {
            return Err(StoreError::Full);
        }
        let mut keys = self.keys.clone();
        keys.insert(profile.name.clone(), secrets);
        // The keys first: keys without a profile are harmless, a profile without keys is not.
        self.save_keys(keys)?;
        match same {
            Some(at) => kept.profiles[at] = profile,
            None => kept.profiles.push(profile),
        }
        self.save(kept)
    }

    pub(crate) fn remove(&mut self, name: &Name) -> Result<(), StoreError> {
        let Some(at) = self
            .kept
            .profiles
            .iter()
            .position(|profile| profile.name == *name)
        else {
            return Err(StoreError::Unknown(name.clone()));
        };
        if self.runs(name) {
            return Err(StoreError::On(name.clone()));
        }
        let settings = &self.kept.settings;
        let to = Target::Through(name.clone());
        if let Some(chain) = settings
            .chains
            .iter()
            .find(|chain| chain.hops.contains(name))
        {
            return Err(StoreError::Used(
                name.clone(),
                format!("the chain {}", chain.name),
            ));
        }
        if let Some(rule) = settings.rules.iter().position(|rule| rule.to == to) {
            return Err(StoreError::Used(name.clone(), format!("rule {}", rule + 1)));
        }
        if settings.otherwise.target.as_ref() == Some(&to) {
            return Err(StoreError::Used(
                name.clone(),
                "the choice for everything else".to_owned(),
            ));
        }
        let mut kept = self.kept.clone();
        kept.profiles.remove(at);
        kept.settings.guards.remove(name);
        self.save(kept)?;
        let mut keys = self.keys.clone();
        keys.remove(name);
        self.save_keys(keys)
    }

    pub(crate) fn arrange(&mut self, mut settings: Settings) -> Result<(), StoreError> {
        let names: Vec<&Name> = self
            .kept
            .profiles
            .iter()
            .map(|profile| &profile.name)
            .collect();
        settings.check(&names)?;
        settings.tidy(&names);
        for chain in &self.kept.settings.chains {
            let stays = settings.chains.iter().any(|other| other.name == chain.name);
            if !stays && self.kept.on.contains(&chain.name) {
                return Err(StoreError::On(chain.name.clone()));
            }
        }
        self.save(Kept {
            settings,
            ..self.kept.clone()
        })
    }

    pub(crate) fn switch(&mut self, on: Vec<Name>) -> Result<(), StoreError> {
        if let Some(name) = on.iter().find(|name| self.hops(name).is_none()) {
            return Err(StoreError::Unknown(name.clone()));
        }
        self.save(Kept {
            on,
            ..self.kept.clone()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnelrow_core::import;
    use tunnelrow_core::settings::Chain;

    fn vpn(name: &str) -> (Profile, Secrets) {
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let file = format!(
            "[Interface]\nPrivateKey={key}\nAddress=10.0.0.2\n[Peer]\nPublicKey={key}\nEndpoint=192.0.2.1:1\nAllowedIPs=0.0.0.0/0\n"
        );
        let read = import::wireguard(name.parse().unwrap(), None, file.as_bytes()).unwrap();
        (read.profile, read.secrets)
    }

    fn with(names: &[&str]) -> (tempfile::TempDir, Store) {
        let place = tempfile::tempdir().unwrap();
        let mut store = Store::open(place.path().to_owned()).unwrap();
        for name in names {
            let (profile, secrets) = vpn(name);
            store.add(profile, secrets, false).unwrap();
        }
        (place, store)
    }

    fn named(text: &str) -> Name {
        text.parse().unwrap()
    }

    #[test]
    fn everything_is_there_after_a_restart() {
        let (place, mut store) = with(&["a", "b"]);
        store
            .arrange(Settings {
                chains: vec![Chain {
                    name: named("c"),
                    hops: vec![named("a"), named("b")],
                }],
                ..Settings::default()
            })
            .unwrap();
        store.switch(vec![named("c")]).unwrap();
        let again = Store::open(place.path().to_owned()).unwrap();
        assert_eq!((again.profiles().len(), again.on()), (2, &[named("c")][..]));
        assert!(again.secrets(&named("a")).is_some());
        assert_eq!(again.hops(&named("c")).unwrap(), [named("a"), named("b")]);
    }

    #[test]
    fn keys_are_only_in_their_own_file_and_only_for_the_owner() {
        let (place, _) = with(&["a"]);
        assert!(
            !fs::read_to_string(place.path().join("state.json"))
                .unwrap()
                .contains("private")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(place.path().join("keys.json"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn a_name_is_there_once() {
        let (_place, mut store) = with(&["a"]);
        for (name, replace) in [("a", false), ("A", true)] {
            let (profile, secrets) = vpn(name);
            assert!(matches!(
                store.add(profile, secrets, replace),
                Err(StoreError::Taken(_))
            ));
        }
        let (profile, secrets) = vpn("a");
        store.add(profile, secrets, true).unwrap();
        assert_eq!(store.profiles().len(), 1);
    }

    #[test]
    fn what_is_used_stays() {
        let (_place, mut store) = with(&["a", "b", "c"]);
        let chain = Chain {
            name: named("both"),
            hops: vec![named("a"), named("b")],
        };
        store
            .arrange(Settings {
                chains: vec![chain],
                ..Settings::default()
            })
            .unwrap();
        assert!(matches!(
            store.remove(&named("a")),
            Err(StoreError::Used(..))
        ));
        store.switch(vec![named("both"), named("c")]).unwrap();
        assert!(matches!(store.remove(&named("c")), Err(StoreError::On(_))));
        assert!(matches!(
            store.arrange(Settings::default()),
            Err(StoreError::On(_))
        ));
        assert!(matches!(
            store.switch(vec![named("x")]),
            Err(StoreError::Unknown(_))
        ));
        store.switch(Vec::new()).unwrap();
        store.arrange(Settings::default()).unwrap();
        store.remove(&named("a")).unwrap();
        assert!(store.secrets(&named("a")).is_none());
    }

    #[test]
    fn a_newer_or_damaged_file_is_left_alone() {
        let (place, _) = with(&[]);
        let path = place.path().join("state.json");
        fs::write(&path, "{\"version\":99}").unwrap();
        assert!(matches!(
            Store::open(place.path().to_owned()),
            Err(StoreError::Newer(_))
        ));
        fs::write(&path, "{").unwrap();
        assert!(matches!(
            Store::open(place.path().to_owned()),
            Err(StoreError::Damaged(..))
        ));
    }
}
