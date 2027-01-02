//! The profiles, the settings and what is switched on, as the service keeps them.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use tunnelrow_core::kind::{Fingerprint, Known, Purpose};
use tunnelrow_core::profile::{Kind, MOST_VPNS, Offer, Profile, SecretText, Secrets};
use tunnelrow_core::settings::{BadSettings, Settings, Target, What};
use tunnelrow_core::text::{Domain, Name};
use tunnelrow_system::journal::write_whole;
use zeroize::Zeroizing;

const VERSION: u32 = 1;
const MOST_TRUSTED: usize = 4;
/// In all rules and all VPNs that are on.
const MOST_IN_ALL: usize = 50_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Kept {
    version: u32,
    profiles: Vec<Profile>,
    settings: Settings,
    on: Vec<Name>,
    /// What a VPN handed out the last time, for kinds that only tell it once connected. The guard needs it before.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    offers: BTreeMap<Name, Offer>,
    /// Domains that a VPN may answer for although another one carries everything.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    agreed: BTreeMap<Name, Vec<Domain>>,
    /// Networks that a server wanted for itself next to a VPN for everything, and got a yes for.
    #[serde(default)]
    agreed_networks: BTreeMap<Name, Vec<IpNet>>,
    /// VPNs that ended, and why. Only the user starts them again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    ended: BTreeMap<Name, String>,
    /// What the servers proved and refused.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    known: BTreeMap<Name, Known>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum StoreError {
    #[error("{0}: {1}")]
    File(String, io::Error),
    #[error("{0} was written by a newer version of tunnelrow")]
    Newer(String),
    #[error("{0} is damaged: {1}")]
    Damaged(String, serde_json::Error),
    #[error("{0} is damaged: it names a VPN that is not in it")]
    Broken(String),
    #[error("{0} is gone, and what was on with it")]
    Lost(String),
    #[error("{0}. To begin empty and keep the old files: tunnelrow off --all")]
    Unread(String),
    #[error(
        "{0}. Everything stays stopped until that is repaired, or until: tunnelrow off --all, which begins empty and keeps the old files"
    )]
    Closed(String),
    #[error(
        "{0} speaks TCP and cannot run through another VPN yet, so in the chain {1} it has to be the first"
    )]
    OnlyFirst(Name, Name),
    #[error("more than {MOST_IN_ALL} networks at once")]
    ManyNetworks,
    #[error("there is already something called {0}")]
    Taken(Name),
    #[error("there is no VPN or chain called {0}")]
    Unknown(Name),
    #[error("{0} is used by {1}")]
    Used(Name, String),
    #[error("{0} came from a file. Import it again to change it")]
    OfFile(Name),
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
    /// Why the files cannot be read. What was on is not known then.
    closed: Option<String>,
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
        // A name that leads nowhere would be passed over, and what belongs to it would go in the open.
        let names: Vec<&Name> = kept.profiles.iter().map(|profile| &profile.name).collect();
        let whole = kept.settings.check(&names).is_ok()
            && kept
                .on
                .iter()
                .all(|name| Self::behind(&kept, name).is_some());
        if !whole {
            let path = directory.join("state.json").display().to_string();
            return Err(StoreError::Broken(path));
        }
        Ok(Self {
            directory,
            kept,
            keys,
            changes: 0,
            closed: None,
        })
    }

    /// A new one has no file yet. When something was held or there are keys, there was one, and nobody knows what it
    /// said.
    pub(crate) fn found(directory: PathBuf, held: bool) -> Result<Self, StoreError> {
        let store = Self::open(directory)?;
        let path = store.directory.join("state.json");
        let is_new = matches!(path.try_exists(), Ok(false));
        if is_new && (held || !store.keys.is_empty()) {
            return Err(StoreError::Lost(path.display().to_string()));
        }
        Ok(store)
    }

    /// Writes the file of a new one, so that it can be missed.
    pub(crate) fn begin(&mut self) -> Result<(), StoreError> {
        self.note(|_| {})
    }

    /// For when the files cannot be read. It knows nothing, says so, and changes nothing.
    pub(crate) fn closed(directory: PathBuf, why: String) -> Self {
        Self {
            directory,
            kept: Kept {
                version: VERSION,
                ..Kept::default()
            },
            keys: BTreeMap::new(),
            changes: 0,
            closed: Some(why),
        }
    }

    pub(crate) fn why_closed(&self) -> Option<&String> {
        self.closed.as_ref()
    }

    /// Puts files that cannot be read aside and begins empty.
    pub(crate) fn begin_anew(&mut self) -> Result<(), StoreError> {
        for name in ["state.json", "keys.json"] {
            let path = self.directory.join(name);
            let aside = (1..1000)
                .map(|number| self.directory.join(format!("{name}.old-{number}")))
                .find(|path| !path.exists());
            let full = || io::Error::from(ErrorKind::AlreadyExists);
            match aside
                .ok_or_else(full)
                .and_then(|aside| fs::rename(&path, aside))
            {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    return Err(StoreError::File(path.display().to_string(), error));
                }
                _ => {}
            }
        }
        *self = Self::open(self.directory.clone())?;
        self.begin()
    }

    /// Refuses what cannot work, and what would take too long to put in place.
    fn fits(kept: &Kept) -> Result<(), StoreError> {
        for chain in &kept.settings.chains {
            let later = chain.hops.iter().skip(1);
            let behind = |hop: &&Name| {
                kept.profiles
                    .iter()
                    .any(|profile| profile.name == **hop && profile.kind.only_first())
            };
            if let Some(hop) = later.into_iter().find(behind) {
                return Err(StoreError::OnlyFirst(hop.clone(), chain.name.clone()));
            }
        }
        let on: BTreeSet<Name> = kept
            .on
            .iter()
            .filter_map(|name| Self::behind(kept, name))
            .flatten()
            .collect();
        let own = on.iter().filter_map(|name| {
            let offer = kept.offers.get(name);
            let profile = || kept.profiles.iter().find(|profile| profile.name == *name);
            offer.or_else(|| Some(&profile()?.offer))
        });
        let rules = kept.settings.rules.iter().map(|rule| {
            let What::Networks(networks) = &rule.what;
            networks.len()
        });
        let count = own
            .map(|offer| offer.networks.len() + offer.excluded.len())
            .chain(rules)
            .sum::<usize>();
        if count > MOST_IN_ALL {
            Err(StoreError::ManyNetworks)
        } else {
            Ok(())
        }
    }

    fn save(&mut self, kept: Kept) -> Result<(), StoreError> {
        if let Some(why) = &self.closed {
            return Err(StoreError::Closed(why.clone()));
        }
        Self::fits(&kept)?;
        let path = self.directory.join("state.json");
        let failed = |error| StoreError::File(path.display().to_string(), error);
        let text = serde_json::to_vec_pretty(&kept).map_err(|error| failed(error.into()))?;
        write_whole(&path, &text).map_err(failed)?;
        self.kept = kept;
        self.changes += 1;
        Ok(())
    }

    /// Writes something that no window changes, so the version of the settings stays.
    fn note(&mut self, act: impl FnOnce(&mut Kept)) -> Result<(), StoreError> {
        let mut kept = self.kept.clone();
        act(&mut kept);
        let changes = self.changes;
        let result = self.save(kept);
        self.changes = changes;
        result
    }

    /// What a VPN hands out, or did the last time.
    pub(crate) fn offer(&self, name: &Name) -> Option<&Offer> {
        let profile = self.profile(name)?;
        Some(self.kept.offers.get(name).unwrap_or(&profile.offer))
    }

    /// Whether a server said what it hands out before.
    pub(crate) fn has_connected(&self, name: &Name) -> bool {
        self.kept.offers.contains_key(name)
    }

    pub(crate) fn agreed(&self, name: &Name) -> &[Domain] {
        self.kept.agreed.get(name).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn agree(&mut self, name: &Name, domains: Vec<Domain>) -> Result<(), StoreError> {
        self.note(|kept| {
            let all = kept.agreed.entry(name.clone()).or_default();
            all.extend(domains);
            all.sort_unstable();
            all.dedup();
        })
    }

    pub(crate) fn agreed_networks(&self, name: &Name) -> &[IpNet] {
        let agreed = self.kept.agreed_networks.get(name);
        agreed.map_or(&[], Vec::as_slice)
    }

    pub(crate) fn agree_to_networks(
        &mut self,
        name: &Name,
        networks: &[IpNet],
    ) -> Result<(), StoreError> {
        self.note(|kept| {
            let all = kept.agreed_networks.entry(name.clone()).or_default();
            all.extend(networks);
            *all = IpNet::aggregate(all);
        })
    }

    pub(crate) fn offered(&mut self, name: &Name, offer: Offer) -> Result<(), StoreError> {
        if self.offer(name) == Some(&offer) {
            return Ok(());
        }
        self.note(|kept| drop(kept.offers.insert(name.clone(), offer)))
    }

    pub(crate) fn known(&self, name: &Name) -> Known {
        self.kept.known.get(name).cloned().unwrap_or_default()
    }

    /// It counts from now on, also when it cannot be written.
    pub(crate) fn learn(
        &mut self,
        name: &Name,
        act: impl Fn(&mut Known),
    ) -> Result<(), StoreError> {
        let mut known = self.known(name);
        act(&mut known);
        if known == self.known(name) {
            return Ok(());
        }
        let result = self.note(|kept| drop(kept.known.insert(name.clone(), known.clone())));
        if result.is_err() {
            self.kept.known.insert(name.clone(), known);
        }
        result
    }

    /// Writes down that a text goes out now. The answer only comes when that is on the disk: without it the text must
    /// not go.
    pub(crate) fn sending(
        &mut self,
        name: &Name,
        purpose: Purpose,
        answer: &std::sync::mpsc::SyncSender<()>,
    ) -> Result<(), StoreError> {
        // Also when it is known already: that can be from a time when it could not be written.
        let mut known = self.known(name);
        known.sent.insert(purpose);
        self.note(|kept| drop(kept.known.insert(name.clone(), known.clone())))?;
        // Whoever asked may be gone.
        let _ = answer.send(());
        Ok(())
    }

    pub(crate) fn ended(&self, name: &Name) -> Option<&String> {
        self.kept.ended.get(name)
    }

    /// `None` when it may start again.
    pub(crate) fn end(&mut self, name: &Name, reason: Option<String>) -> Result<(), StoreError> {
        if self.ended(name) == reason.as_ref() {
            return Ok(());
        }
        self.note(|kept| match reason {
            Some(reason) => drop(kept.ended.insert(name.clone(), reason)),
            None => drop(kept.ended.remove(name)),
        })
    }

    /// The user trusts the certificate with this fingerprint.
    pub(crate) fn trust(&mut self, name: &Name, print: Fingerprint) -> Result<(), StoreError> {
        self.note(|kept| {
            let profile = kept.profiles.iter_mut().find(|other| other.name == *name);
            if let Some(profile) = profile
                && !profile.trusted.contains(&print)
            {
                // Servers change their certificate, so the oldest one goes.
                if profile.trusted.len() >= MOST_TRUSTED {
                    profile.trusted.remove(0);
                }
                profile.trusted.push(print);
            }
        })
    }

    /// Keeps a text of the user, or forgets it.
    pub(crate) fn keep(
        &mut self,
        name: &Name,
        purpose: Purpose,
        text: Option<SecretText>,
    ) -> Result<(), StoreError> {
        let mut keys = self.keys.clone();
        let Some(Secrets::Texts(texts)) = keys.get_mut(name) else {
            return Ok(());
        };
        if texts.get(&purpose) == text.as_ref() {
            return Ok(());
        }
        match text {
            Some(text) => drop(texts.insert(purpose, text)),
            None => drop(texts.remove(&purpose)),
        }
        self.save_keys(keys)
    }

    /// Takes over the answers of the user that worked, each with whether it is kept.
    pub(crate) fn worked(
        &mut self,
        name: &Name,
        given: BTreeMap<Purpose, (SecretText, bool)>,
    ) -> Result<(), StoreError> {
        for (purpose, (text, keep)) in given {
            let is_kept = matches!(self.secrets(name), Some(Secrets::Texts(texts)) if texts.get(&purpose) == Some(&text));
            if keep || !is_kept {
                // What was kept before is wrong now, and would be sent again after a restart.
                self.keep(name, purpose, keep.then_some(text))?;
            }
            self.learn(name, |known| {
                known.refused.remove(&purpose);
                known.sent.remove(&purpose);
            })?;
        }
        Ok(())
    }

    fn save_keys(&mut self, keys: BTreeMap<Name, Secrets>) -> Result<(), StoreError> {
        if let Some(why) = &self.closed {
            return Err(StoreError::Closed(why.clone()));
        }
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
        Self::behind(&self.kept, name)
    }

    fn behind(kept: &Kept, name: &Name) -> Option<Vec<Name>> {
        if kept.profiles.iter().any(|profile| profile.name == *name) {
            return Some(vec![name.clone()]);
        }
        kept.settings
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
        kept.offers.remove(&profile.name);
        kept.agreed.remove(&profile.name);
        kept.agreed_networks.remove(&profile.name);
        kept.ended.remove(&profile.name);
        // The user says again how it is.
        kept.known.remove(&profile.name);
        match same {
            Some(at) => kept.profiles[at] = profile,
            None => kept.profiles.push(profile),
        }
        // Before the keys, so that those of the old one stay when the new one is refused.
        Self::fits(&kept)?;
        // The keys first: keys without a profile are harmless, a profile without keys is not.
        self.save_keys(keys)?;
        self.save(kept)
    }

    /// What somebody said about a VPN, and which secrets are kept for it.
    pub(crate) fn form(&self, name: &Name) -> Result<(Profile, Vec<Purpose>), StoreError> {
        let profile = self
            .profile(name)
            .ok_or_else(|| StoreError::Unknown(name.clone()))?;
        if !matches!(profile.kind, Kind::L2tp(_)) {
            return Err(StoreError::OfFile(name.clone()));
        }
        let kept = match self.secrets(name) {
            Some(Secrets::Texts(texts)) => texts.keys().copied().collect(),
            _ => Vec::new(),
        };
        Ok((profile.clone(), kept))
    }

    /// Another server never gets what was kept for this one, and another user never the password of this one.
    pub(crate) fn change(&mut self, profile: Profile) -> Result<(), StoreError> {
        let (before, _) = self.form(&profile.name)?;
        let (Kind::L2tp(old), Kind::L2tp(new)) = (&before.kind, &profile.kind) else {
            return Err(StoreError::OfFile(profile.name));
        };
        let same_server = old.server == new.server;
        let same_user = same_server && old.user == new.user;
        // Who allows a server to prove nothing from now on means the one that proved it before as well.
        let same_proof = same_user && (old.plain_password || !new.plain_password);
        let mut texts = match self.secrets(&profile.name) {
            Some(Secrets::Texts(texts)) => texts.clone(),
            _ => BTreeMap::new(),
        };
        texts.retain(|purpose, _| same_user || same_server && *purpose == Purpose::SharedSecret);
        let known = self.known(&profile.name);
        let name = profile.name.clone();
        self.add(profile, Secrets::Texts(texts), true)?;
        if same_user {
            // All of it, because some of it says which text must not be sent again.
            self.learn(&name, |now| {
                *now = Known {
                    mutual: known.mutual && same_proof,
                    ..known.clone()
                };
            })?;
        }
        Ok(())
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
        kept.offers.remove(name);
        kept.agreed.remove(name);
        kept.agreed_networks.remove(name);
        kept.ended.remove(name);
        kept.known.remove(name);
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
    use tunnelrow_core::l2tp::L2tp;
    use tunnelrow_core::profile::Kind;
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
    fn what_ended_and_what_was_offered_is_known_after_a_restart() {
        let (place, mut store) = with(&["a"]);
        let (name, before) = (named("a"), store.changes);
        let offer = Offer {
            addresses: vec!["10.0.0.9".parse().unwrap()],
            ..Offer::default()
        };
        store.offered(&name, offer.clone()).unwrap();
        store.end(&name, Some("no".to_owned())).unwrap();
        let domains: Vec<Domain> = vec!["corp.example".parse().unwrap()];
        store.agree(&name, domains.clone()).unwrap();
        // A window that shows the settings has nothing new to show.
        assert_eq!(store.changes, before);
        let mut again = Store::open(place.path().to_owned()).unwrap();
        assert_eq!(again.offer(&name), Some(&offer));
        assert_eq!(again.agreed(&name), domains);
        assert_eq!(again.ended(&name).unwrap(), "no");
        again.end(&name, None).unwrap();
        let (profile, secrets) = vpn("a");
        again.add(profile.clone(), secrets, true).unwrap();
        assert_eq!(again.offer(&name), Some(&profile.offer));
        assert!(again.ended(&name).is_none());
    }

    #[test]
    fn what_a_server_proved_and_refused_is_known_until_the_user_says_otherwise() {
        let directory = tempfile::tempdir().unwrap();
        let open = || Store::open(directory.path().to_owned()).unwrap();
        let mut store = open();
        let (profile, secrets) = vpn("a");
        let name = profile.name.clone();
        store.add(profile.clone(), secrets.clone(), false).unwrap();
        assert_eq!(store.known(&name), Known::default());
        let known = Known {
            mutual: true,
            refused: [Purpose::Password].into(),
            sent: [Purpose::SharedSecret].into(),
        };
        store.learn(&name, |now| *now = known.clone()).unwrap();
        // Switching off and on, and what else changes, takes nothing away.
        store.switch(vec![name.clone()]).unwrap();
        store.switch(Vec::new()).unwrap();
        assert_eq!(open().known(&name), known);
        // It counts too when the disk is full.
        fs::remove_dir_all(directory.path()).unwrap();
        fs::write(directory.path(), "").unwrap();
        assert!(store.learn(&name, |known| known.refused.clear()).is_err());
        assert!(store.known(&name).mutual && store.known(&name).refused.is_empty());
        fs::remove_file(directory.path()).unwrap();
        fs::create_dir(directory.path()).unwrap();
        store.add(profile, secrets, true).unwrap();
        assert_eq!(open().known(&name), Known::default());
    }

    #[test]
    fn what_goes_out_is_on_the_disk_before_the_answer_comes() {
        let directory = tempfile::tempdir().unwrap();
        let place = directory.path().join("state");
        fs::create_dir(&place).unwrap();
        let mut store = Store::open(place.clone()).unwrap();
        let (profile, secrets) = vpn("a");
        let name = profile.name.clone();
        store.add(profile, secrets, false).unwrap();
        let (sender, answer) = std::sync::mpsc::sync_channel(1);
        store.sending(&name, Purpose::Password, &sender).unwrap();
        answer.try_recv().unwrap();
        // What another start finds, also when this one never ends in order.
        let known = Store::open(place.clone()).unwrap().known(&name);
        assert!(known.sent.contains(&Purpose::Password));
        store.learn(&name, |known| known.sent.clear()).unwrap();
        fs::remove_dir_all(&place).unwrap();
        fs::write(&place, "no directory").unwrap();
        for _ in 0..2 {
            store
                .sending(&name, Purpose::Password, &sender)
                .unwrap_err();
            answer.try_recv().unwrap_err();
        }
    }

    #[test]
    fn a_yes_for_networks_goes_with_the_vpn_that_got_it() {
        let nets: Vec<IpNet> = vec!["198.51.100.0/24".parse().unwrap()];
        for replaces in [true, false] {
            let (place, _) = with(&["a"]);
            let mut store = Store::open(place.path().to_owned()).unwrap();
            let name: Name = "a".parse().unwrap();
            store.agree_to_networks(&name, &nets).unwrap();
            let again = Store::open(place.path().to_owned()).unwrap();
            assert_eq!(again.agreed_networks(&name), nets);
            if !replaces {
                store.remove(&name).unwrap();
                assert_eq!(store.agreed_networks(&name), []);
            }
            let (profile, secrets) = vpn("a");
            store.add(profile, secrets, replaces).unwrap();
            assert!(store.agreed_networks(&name).is_empty(), "{replaces}");
        }
    }

    #[test]
    fn an_answer_that_works_takes_the_place_of_what_was_refused() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = Store::open(directory.path().to_owned()).unwrap();
        let kind = Kind::L2tp(L2tp {
            server: "203.0.113.7:500".to_owned().try_into().unwrap(),
            user: "eva".to_owned(),
            local_name: None,
            old_ciphers: false,
            plain_password: false,
        });
        let offer = Offer {
            networks: vec!["10.0.0.0/8".parse().unwrap()],
            ..Offer::default()
        };
        let name: Name = "a".parse().unwrap();
        let profile = Profile::new(name.clone(), None, offer, kind).unwrap();
        let text = |text: &str| SecretText::new(text.to_owned());
        let old = [
            (Purpose::Password, text("old")),
            (Purpose::SharedSecret, text("secret")),
        ];
        let kept = |store: &Store| match store.secrets(&name) {
            Some(Secrets::Texts(texts)) => texts.clone(),
            _ => panic!("texts"),
        };
        let refuse = |store: &mut Store| {
            let mark = |known: &mut Known| assert!(known.refused.insert(Purpose::Password));
            store.learn(&name, mark).unwrap();
        };
        store
            .add(profile, Secrets::Texts(old.clone().into()), false)
            .unwrap();
        // An offer without an answer, such as one from before the refusal, says nothing about it.
        refuse(&mut store);
        store.worked(&name, BTreeMap::new()).unwrap();
        assert!(store.known(&name).refused.contains(&Purpose::Password));
        // The same text again: it was right all the time, and stays kept.
        let given = |word: &str, keep| [(Purpose::Password, (text(word), keep))].into();
        store.worked(&name, given("old", false)).unwrap();
        assert_eq!(kept(&store), old.clone().into());
        assert!(store.known(&name).refused.is_empty());
        // Another one that is not kept: the old one is wrong, and must not be sent after a restart.
        refuse(&mut store);
        store.worked(&name, given("new", false)).unwrap();
        assert_eq!(kept(&store), [old[1].clone()].into());
        assert!(store.known(&name).refused.is_empty());
        store.worked(&name, given("newer", true)).unwrap();
        assert_eq!(kept(&store)[&Purpose::Password], text("newer"));
    }

    #[test]
    fn what_is_kept_goes_to_nobody_else_when_a_vpn_changes() {
        use tunnelrow_core::l2tp::L2tp;
        let make = |server: &str, user: &str, networks: &str, plain: bool| {
            let kind = Kind::L2tp(L2tp {
                server: server.to_owned().try_into().unwrap(),
                user: user.to_owned(),
                local_name: None,
                old_ciphers: false,
                plain_password: plain,
            });
            let offer = Offer {
                networks: vec![networks.parse().unwrap()],
                ..Offer::default()
            };
            Profile::new(named("office"), None, offer, kind).unwrap()
        };
        let both = [Purpose::Password, Purpose::SharedSecret];
        let one = [Purpose::SharedSecret];
        let first = make("a.example:500", "eva", "10.0.0.0/8", false);
        for (next, kept, mutual) in [
            (
                make("a.example:500", "eva", "10.1.0.0/16", false),
                &both[..],
                true,
            ),
            (
                make("a.example:500", "eva", "10.0.0.0/8", true),
                &both[..],
                false,
            ),
            (
                make("a.example:500", "adam", "10.0.0.0/8", false),
                &one[..],
                false,
            ),
            (
                make("b.example:500", "eva", "10.0.0.0/8", false),
                &[][..],
                false,
            ),
        ] {
            let (_place, mut store) = with(&["a"]);
            let texts = both.map(|purpose| (purpose, SecretText::new("x".to_owned())));
            store
                .add(first.clone(), Secrets::Texts(texts.into()), false)
                .unwrap();
            store
                .learn(&named("office"), |known| {
                    known.mutual = true;
                    known.refused.insert(Purpose::Password);
                })
                .unwrap();
            store.change(next.clone()).unwrap();
            assert_eq!(store.form(&named("office")).unwrap(), (next, kept.to_vec()));
            assert_eq!(store.known(&named("office")).mutual, mutual);
            // A refused password that is still there is not sent again by itself.
            let is_refused = !store.known(&named("office")).refused.is_empty();
            assert_eq!(is_refused, kept.contains(&Purpose::Password));
            store.switch(vec![named("office")]).unwrap();
            assert!(matches!(
                store.change(first.clone()),
                Err(StoreError::On(_))
            ));
            assert!(matches!(
                store.form(&named("a")),
                Err(StoreError::OfFile(_))
            ));
            assert!(matches!(
                store.form(&named("x")),
                Err(StoreError::Unknown(_))
            ));
        }
    }

    #[test]
    fn a_store_that_cannot_be_read_changes_nothing_until_it_begins_anew() {
        let (place, _) = with(&["a"]);
        let state = place.path().join("state.json");
        fs::write(&state, "{\"version\": 1, \"prof").unwrap();
        let why = Store::open(place.path().to_owned())
            .err()
            .unwrap()
            .to_string();
        let mut store = Store::closed(place.path().to_owned(), why);
        assert!(store.why_closed().unwrap().contains("damaged"));
        let (profile, secrets) = vpn("b");
        assert!(matches!(
            store.add(profile, secrets, false),
            Err(StoreError::Closed(_))
        ));
        assert!(matches!(
            store.switch(Vec::new()),
            Err(StoreError::Closed(_))
        ));
        assert_eq!(
            fs::read_to_string(&state).unwrap(),
            "{\"version\": 1, \"prof"
        );
        store.begin_anew().unwrap();
        assert!(Store::found(store.directory.clone(), true).is_ok());
        assert!(store.why_closed().is_none() && store.profiles().is_empty());
        assert!(
            place.path().join("state.json.old-1").exists()
                && place.path().join("keys.json.old-1").exists()
        );
        let (profile, secrets) = vpn("b");
        store.add(profile, secrets, false).unwrap();
    }

    #[test]
    fn a_vpn_over_tcp_is_refused_where_the_chain_is_made() {
        let (_place, mut store) = with(&["a", "b"]);
        let file = |protocol: &str| {
            let text = format!(
                "client\nremote 192.0.2.1 443 {protocol}\npeer-fingerprint {}\n",
                "ab".repeat(32)
            );
            tunnelrow_openvpn::import::read(named("t"), None, text.as_bytes(), &|_| None).unwrap()
        };
        let tcp = file("tcp");
        store.add(tcp.profile, tcp.secrets, false).unwrap();
        let chain = |hops: [&str; 2]| Settings {
            chains: vec![Chain {
                name: named("c"),
                hops: hops.map(named).to_vec(),
            }],
            ..Settings::default()
        };
        let refused = store.arrange(chain(["a", "t"])).unwrap_err();
        assert!(refused.to_string().starts_with("t speaks TCP"), "{refused}");
        store.arrange(chain(["t", "a"])).unwrap();
        // Nor can one take the place of another in a chain that is there.
        let udp = file("udp");
        store.add(udp.profile, udp.secrets, true).unwrap();
        store.arrange(chain(["a", "t"])).unwrap();
        let mut tcp = file("tcp");
        let Secrets::Texts(texts) = &mut tcp.secrets else {
            panic!("texts")
        };
        texts.insert(Purpose::Password, SecretText::new("other".to_owned()));
        assert!(matches!(
            store.add(tcp.profile, tcp.secrets, true),
            Err(StoreError::OnlyFirst(..))
        ));
        let kept = store.secrets(&named("t"));
        assert!(matches!(kept, Some(Secrets::Texts(texts)) if texts.is_empty()));
    }

    #[test]
    fn all_networks_together_have_a_limit() {
        let (_place, mut store) = with(&["a"]);
        let rule = |at: u32| tunnelrow_core::settings::Rule {
            what: What::Networks(
                (0..4000)
                    .map(|low| {
                        format!("{}.{}.{}.0/24", at + 1, low / 250, low % 250)
                            .parse()
                            .unwrap()
                    })
                    .collect(),
            ),
            to: Target::Direct,
            guard: None,
        };
        let many = |count| Settings {
            rules: (0..count).map(rule).collect(),
            ..Settings::default()
        };
        store.arrange(many(12)).unwrap();
        assert!(matches!(
            store.arrange(many(13)),
            Err(StoreError::ManyNetworks)
        ));
    }

    #[test]
    fn only_the_last_certificates_stay_trusted() {
        let (_place, mut store) = with(&["a"]);
        let print = |digit: &str| Fingerprint::try_from(digit.repeat(64)).unwrap();
        for digit in ["1", "1", "2", "3", "4", "5"] {
            store.trust(&named("a"), print(digit)).unwrap();
        }
        let trusted = &store.profile(&named("a")).unwrap().trusted;
        assert_eq!(*trusted, ["2", "3", "4", "5"].map(print));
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
        fs::write(
            &path,
            "{\"version\":1,\"profiles\":[],\"settings\":{},\"on\":[\"gone\"]}",
        )
        .unwrap();
        assert!(matches!(
            Store::open(place.path().to_owned()),
            Err(StoreError::Broken(_))
        ));
        fs::write(&path, "{").unwrap();
        assert!(matches!(
            Store::open(place.path().to_owned()),
            Err(StoreError::Damaged(..))
        ));
    }
}
