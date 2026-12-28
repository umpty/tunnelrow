//! Handing files to the service. One bad file does not hold the others back.

use crate::files::{Files, Form, Found};
use crate::service;
use anyhow::Context;
use serde::Serialize;
use tunnelrow_core::control::Request;
use tunnelrow_core::import::{self, Why};
use tunnelrow_core::profile::Profile;
use tunnelrow_core::text::{Name, shown};

/// What happened to one file.
#[derive(Debug, Serialize)]
pub struct Outcome {
    /// The name of the file, written so that it can be shown.
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added: Option<Profile>,
    pub left_out: Vec<LeftOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LeftOut {
    pub line: usize,
    pub key: String,
    pub value: String,
    pub script: bool,
    /// Nobody here knows what it means.
    pub unknown: bool,
    /// Nothing is left out: `value` is a warning.
    pub warning: bool,
}

/// How the VPNs are named and what happens to one that has the same name.
#[derive(Debug, Default)]
pub struct Wish<'a> {
    pub name: Option<&'a Name>,
    pub group: Option<&'a Name>,
    pub replace: bool,
}

fn one(files: &Files, found: &Found, wish: &Wish<'_>) -> anyhow::Result<(Profile, Vec<LeftOut>)> {
    let name = match (wish.name, found.name.as_str()) {
        (Some(name), _) => name.clone(),
        (None, stem) => stem
            .parse()
            .with_context(|| format!("\"{}\" cannot be a name", shown(stem)))?,
    };
    let group = wish.group.cloned();
    let read = match found.form {
        Form::WireGuard => import::wireguard(name, group, &found.bytes)?,
        Form::OpenVpn => {
            let beside = |name: &str| files.beside(found, name);
            tunnelrow_openvpn::import::read(name, group, &found.bytes, &beside)?
        }
    };
    let profile = Box::new(read.profile.clone());
    service::order(&Request::Add {
        profile,
        secrets: read.secrets,
        replace: wish.replace,
    })?;
    let left_out = read.left_out.into_iter().map(|left| LeftOut {
        line: left.line,
        key: left.key,
        value: left.value,
        script: left.why == Why::Script,
        unknown: left.why == Why::Unknown,
        warning: left.why == Why::Warning,
    });
    Ok((read.profile, left_out.collect()))
}

pub fn bring(files: &Files, wish: &Wish<'_>) -> Vec<Outcome> {
    files
        .found
        .iter()
        .map(|found| {
            let file = shown(&found.name);
            match one(files, found, wish) {
                Ok((profile, left_out)) => Outcome {
                    file,
                    added: Some(profile),
                    left_out,
                    problem: None,
                },
                Err(error) => Outcome {
                    file,
                    added: None,
                    left_out: Vec::new(),
                    problem: Some(format!("{error:#}")),
                },
            }
        })
        .collect()
}
