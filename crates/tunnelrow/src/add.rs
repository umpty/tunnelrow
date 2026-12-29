//! Adding a VPN that has no file.

use crate::options::AddKind;
use anyhow::{Context, ensure};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use tunnelrow_client::add::{Gate, Office};
use tunnelrow_client::service as client;
use tunnelrow_core::kind::Purpose;
use tunnelrow_core::profile::SecretText;
use zeroize::Zeroizing;

const LARGEST: u64 = 1 << 16;

fn read(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    let shown = || tunnelrow_core::text::shown(&path.display().to_string());
    let length = File::open(path)
        .and_then(|file| file.take(LARGEST + 1).read_to_string(&mut text))
        .with_context(shown)?;
    ensure!(
        length as u64 <= LARGEST,
        "{}: larger than {LARGEST} bytes",
        shown()
    );
    Ok(text)
}

pub(crate) fn add(kind: AddKind) -> anyhow::Result<()> {
    match kind {
        AddKind::L2tp { .. } => l2tp(kind),
        AddKind::Fortigate { .. } => fortigate(kind),
    }
}

fn fortigate(kind: AddKind) -> anyhow::Result<()> {
    let AddKind::Fortigate {
        name,
        server: place,
        user,
        realm,
        browser,
        domain,
        certificate,
        key,
        group,
        replace,
    } = kind
    else {
        return Ok(());
    };
    let mut texts = BTreeMap::new();
    if let Some(key) = key {
        let text = read(&key)?;
        ensure!(
            text.contains("PRIVATE KEY-----"),
            "the key has to be in PEM. A .p12 file is taken apart with openssl pkcs12"
        );
        texts.insert(Purpose::PrivateKey, SecretText::new(text.to_string()));
    }
    let certificate = certificate
        .map(|path| read(&path).map(|text| text.to_string()))
        .transpose()?;
    let gate = Gate {
        server: place,
        user: user.unwrap_or_default(),
        realm,
        browser,
        domains: domain,
    };
    client::order(&gate.named(name, group, replace, certificate, texts)?)
}

fn l2tp(kind: AddKind) -> anyhow::Result<()> {
    let AddKind::L2tp {
        name,
        server,
        user,
        networks,
        domains,
        local_name,
        old_ciphers,
        plain_password,
        group,
        replace,
    } = kind
    else {
        return Ok(());
    };
    let office = Office {
        server,
        user,
        networks,
        domains,
        local_name,
        old_ciphers,
        plain_password,
    };
    client::order(&office.named(name, group, replace)?)
}
