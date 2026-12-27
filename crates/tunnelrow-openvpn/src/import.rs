//! Reading an `.ovpn` file. It is written by a stranger: nothing in it is run, and no other file is opened for it.

use crate::data::Cipher;
use crate::session;
use std::collections::BTreeMap;
use std::fmt;
use tunnelrow_core::import::{ImportError, Imported, LARGEST_FILE, LeftOut, Problem, Why};
use tunnelrow_core::kind::{Fingerprint, Protocol, Purpose};
use tunnelrow_core::profile::{
    By, Digest, Endpoint, Framing, Hidden, Kind, Offer, OpenVpn, Profile, SecretText, Secrets,
    ServerName,
};
use tunnelrow_core::text::{Name, shown};
use zeroize::Zeroizing;

const USUAL_PORT: &str = "1194";

/// Lines that change nothing here, because they say what happens anyway or are about the program `openvpn` itself.
const NOTHING: &[&str] = &[
    "allow-compression",
    "auth-nocache",
    "auth-retry",
    "bind",
    "block-outside-dns",
    "client",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "dev",
    "dev-type",
    "disable-dco",
    "disable-occ",
    "echo",
    "explicit-exit-notify",
    "fast-io",
    "float",
    "hand-window",
    "ignore-unknown-option",
    "key-method",
    "link-mtu",
    "lport",
    "mssfix",
    "mtu-disc",
    "mute",
    "mute-replay-warnings",
    "ncp-disable",
    "nobind",
    "opt-verify",
    "persist-key",
    "persist-local-ip",
    "persist-remote-ip",
    "persist-tun",
    "ping-timer-rem",
    "pull",
    "push-peer-info",
    "rcvbuf",
    "remote-random",
    "remote-random-hostname",
    "reneg-bytes",
    "reneg-pkts",
    "reneg-sec",
    "replay-window",
    "resolv-retry",
    "route-delay",
    "route-method",
    "server-poll-timeout",
    "setenv-safe",
    "sndbuf",
    "socket-flags",
    "tls-client",
    "tls-exit",
    "tls-timeout",
    "topology",
    "tran-window",
    "tun-mtu-extra",
    "tun-mtu-max",
    "txqueuelen",
    "verb",
    "windows-driver",
];

const SCRIPTS: &[&str] = &[
    "auth-user-pass-verify",
    "client-connect",
    "client-crresponse",
    "client-disconnect",
    "dns-updown",
    "down",
    "down-pre",
    "ipchange",
    "iproute",
    "learn-address",
    "plugin",
    "route-pre-down",
    "route-up",
    "script-security",
    "tls-crypt-v2-verify",
    "tls-verify",
    "up",
    "up-delay",
    "up-restart",
];

const ELSEWHERE: &[&str] = &[
    "cd",
    "chroot",
    "daemon",
    "group",
    "ip-win32",
    "log",
    "log-append",
    "machine-readable-output",
    "management",
    "management-client",
    "management-hold",
    "management-query-passwords",
    "management-query-remote",
    "nice",
    "register-dns",
    "route-noexec",
    "ifconfig-noexec",
    "status",
    "syslog",
    "tap-sleep",
    "tmp-dir",
    "user",
    "writepid",
];

/// What a server can hand out, and a file as well.
const OPTIONS: &[&str] = &[
    "dhcp-option",
    "dns",
    "ifconfig",
    "ifconfig-ipv6",
    "keepalive",
    "ping",
    "ping-restart",
    "redirect-gateway",
    "route",
    "route-ipv6",
    "tun-mtu",
];

const IMPOSSIBLE: &[&str] = &[
    "capath",
    "ns-cert-type",
    "remote-cert-ku",
    "tls-remote",
    "verify-hash",
    "x509-username-field",
    "cryptoapicert",
    "fragment",
    "http-proxy",
    "pkcs11-id",
    "pkcs11-providers",
    "pkcs12",
    "secret",
    "server",
    "socks-proxy",
    "tls-server",
];

#[derive(Default)]
#[expect(clippy::struct_excessive_bools, reason = "each is one line of a file")]
struct Read {
    remotes: Vec<(String, Option<String>, Option<String>, usize)>,
    port: Option<String>,
    protocol: Option<String>,
    blocks: BTreeMap<&'static str, Zeroizing<String>>,
    hidden: Option<Hidden>,
    direction: Option<bool>,
    signs_in: bool,
    code: Option<String>,
    digest: Digest,
    cipher: Option<String>,
    ciphers: Vec<String>,
    server_name: Option<ServerName>,
    server_only: bool,
    framing: Option<Framing>,
    options: Vec<String>,
    own_routes: bool,
    newest_only: bool,
    ignored: Vec<String>,
    left_out: Vec<LeftOut>,
}

fn bad(setting: &'static str, reason: impl fmt::Display) -> Problem {
    Problem::Value {
        setting,
        reason: reason.to_string(),
    }
}

/// The words of a line. Quotes hold words together, and a mark for a remark ends the line.
fn words(line: &str) -> Option<Vec<String>> {
    let mut words: Vec<String> = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut letters = line.chars();
    while let Some(letter) = letters.next() {
        match (quote, letter) {
            (Some(mark), _) if letter == mark => quote = None,
            (None | Some('"'), '\\') => word.get_or_insert_default().push(letters.next()?),
            (None, '"' | '\'') => {
                quote = Some(letter);
                word.get_or_insert_default();
            }
            (None, '#' | ';') if word.is_none() => break,
            (None, _) if letter.is_whitespace() => words.extend(word.take()),
            _ => word.get_or_insert_default().push(letter),
        }
    }
    words.extend(word);
    quote.is_none().then_some(words)
}

/// Blocks whose content is taken over, by their names.
fn block(name: &str) -> Option<&'static str> {
    [
        "ca",
        "cert",
        "key",
        "extra-certs",
        "tls-auth",
        "tls-crypt",
        "tls-crypt-v2",
        "auth-user-pass",
        "peer-fingerprint",
        "crl-verify",
        "dh",
    ]
    .into_iter()
    .find(|known| *known == name)
}

/// Gives a file that is next to the one that is read, by its bare name.
pub type Beside<'a> = &'a dyn Fn(&str) -> Option<Zeroizing<Vec<u8>>>;

pub fn read(
    name: Name,
    group: Option<Name>,
    bytes: &[u8],
    beside: Beside<'_>,
) -> Result<Imported, ImportError> {
    let whole = |problem| ImportError {
        line: None,
        problem,
    };
    if bytes.len() > LARGEST_FILE {
        return Err(whole(Problem::Large));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| whole(Problem::NotText))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut read = Read::default();
    let mut lines = text.lines().enumerate();
    while let Some((at, line)) = lines.next() {
        let line = line.trim();
        let number = at + 1;
        let here = |problem| ImportError {
            line: Some(number),
            problem,
        };
        let tag = line
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'));
        if let Some(tag) = tag {
            if tag == "connection" || tag == "/connection" {
                continue;
            }
            let known = block(tag).ok_or_else(|| here(Problem::Unknown(shown(tag))))?;
            let end = format!("</{tag}>");
            let mut content = Zeroizing::new(String::new());
            loop {
                let (_, line) = lines
                    .next()
                    .ok_or_else(|| here(Problem::Missing("the end of the block")))?;
                if line.trim() == end {
                    break;
                }
                content.push_str(line.trim_end());
                content.push('\n');
            }
            read.blocks.insert(known, content);
            continue;
        }
        let words = words(line)
            .ok_or_else(|| here(Problem::Unsupported("a quote without an end".to_owned())))?;
        if let Some((setting, values)) = words.split_first() {
            read.take(setting.trim_start_matches("--"), values, number, beside)
                .map_err(here)?;
        }
    }
    read.finish(name, group)
}

impl Read {
    fn leave(&mut self, line: usize, key: &str, values: &[String], why: Why) {
        self.left_out.push(LeftOut {
            line,
            key: shown(key),
            value: shown(&values.join(" ")),
            why,
        });
    }

    #[expect(clippy::too_many_lines, reason = "one line for each setting")]
    fn take(
        &mut self,
        key: &str,
        values: &[String],
        line: usize,
        beside: Beside<'_>,
    ) -> Result<(), Problem> {
        let value = |at: usize| values.get(at).map_or("", String::as_str);
        match key {
            "remote" => self.remotes.push((
                value(0).to_owned(),
                values.get(1).cloned(),
                values.get(2).cloned(),
                line,
            )),
            "port" | "rport" => self.port = Some(value(0).to_owned()),
            "proto" | "proto-force" => self.protocol = Some(value(0).to_owned()),
            "dev" if !value(0).starts_with("tun") => {
                return Err(Problem::Unsupported("dev tap".to_owned()));
            }
            "dev-type" if value(0) != "tun" => {
                return Err(Problem::Unsupported("dev-type tap".to_owned()));
            }
            "ca" | "cert" | "key" | "extra-certs" | "tls-auth" | "tls-crypt" | "tls-crypt-v2"
            | "crl-verify" => {
                if key == "tls-auth" && !value(1).is_empty() {
                    self.direction = Some(direction(value(1))?);
                }
                let known = block(key).unwrap_or("a key");
                if value(0) != "[inline]" {
                    // Only from the same place, whatever the path says, and only what is a key or a certificate.
                    let bare = value(0).rsplit(['/', '\\']).next().unwrap_or_default();
                    let content = beside(bare).ok_or(Problem::OtherFile(known))?;
                    let content =
                        std::str::from_utf8(&content).map_err(|_| Problem::OtherFile(known))?;
                    if !content.contains("-----BEGIN ") {
                        return Err(Problem::OtherFile(known));
                    }
                    self.blocks
                        .insert(known, Zeroizing::new(content.to_owned()));
                }
            }
            "key-direction" => self.direction = Some(direction(value(0))?),
            "auth-user-pass" => {
                self.signs_in = true;
                if !values.is_empty() && value(0) != "[inline]" {
                    self.leave(line, key, values, Why::Elsewhere);
                }
            }
            "static-challenge" => self.code = Some(value(0).to_owned()),
            "auth" => {
                self.digest = match value(0).to_ascii_uppercase().as_str() {
                    "SHA1" | "SHA" => Digest::Sha1,
                    "SHA256" => Digest::Sha256,
                    "SHA384" => Digest::Sha384,
                    "SHA512" => Digest::Sha512,
                    // Newer ciphers do without it, and those are asked for.
                    "NONE" => return Ok(()),
                    other => return Err(Problem::Unsupported(format!("auth {}", shown(other)))),
                };
            }
            "cipher" => self.cipher = Some(value(0).to_owned()),
            "data-ciphers" | "ncp-ciphers" => {
                self.ciphers = value(0)
                    .split(':')
                    .map(|name| name.trim_start_matches('?').to_owned())
                    .collect();
            }
            "data-ciphers-fallback" => self.ciphers.push(value(0).to_owned()),
            "verify-x509-name" => {
                let by = match value(1) {
                    "name" => By::Name,
                    "name-prefix" => By::Prefix,
                    "" | "subject" => By::Subject,
                    other => {
                        return Err(bad(
                            "verify-x509-name",
                            format_args!("unknown kind {}", shown(other)),
                        ));
                    }
                };
                self.server_name = Some(ServerName {
                    text: value(0).to_owned(),
                    by,
                });
            }
            "remote-cert-tls" | "remote-cert-eku" => {
                if value(0) == "client" {
                    return Err(Problem::Unsupported("remote-cert-tls client".to_owned()));
                }
                self.server_only = true;
            }
            "peer-fingerprint" => {
                let prints = self.blocks.entry("peer-fingerprint").or_default();
                prints.push_str(value(0));
                prints.push('\n');
            }
            "ns-cert-type" if value(0) == "server" => self.server_only = true,
            "tls-version-min" => match value(0) {
                "1.0" | "1.1" | "1.2" => {}
                "1.3" => self.newest_only = true,
                other => return Err(bad("tls-version-min", shown(other))),
            },
            "tls-cert-profile" if value(0) == "suiteb" => {
                return Err(Problem::Unsupported("tls-cert-profile suiteb".to_owned()));
            }
            "tls-cert-profile" => {}
            "comp-lzo" => self.framing = Some(Framing::Lzo),
            "compress" => {
                self.framing = Some(match value(0) {
                    "" | "stub" | "lz4" => Framing::Stub,
                    "stub-v2" | "lz4-v2" => Framing::Stub2,
                    "lzo" => Framing::Lzo,
                    "migrate" => return Ok(()),
                    other => {
                        return Err(Problem::Unsupported(format!("compress {}", shown(other))));
                    }
                });
            }
            "route-nopull" => self.own_routes = true,
            "pull-filter" => match value(0) {
                "ignore" | "reject" => self.ignored.push(value(1).to_owned()),
                _ => self.leave(line, key, values, Why::Unknown),
            },
            _ if OPTIONS.contains(&key) => self
                .options
                .push([&[key.to_owned()], values].concat().join(" ")),
            _ if NOTHING.contains(&key) => {}
            _ if SCRIPTS.contains(&key) => self.leave(line, key, values, Why::Script),
            _ if ELSEWHERE.contains(&key) => self.leave(line, key, values, Why::Elsewhere),
            _ if IMPOSSIBLE.contains(&key) => return Err(Problem::Unsupported(key.to_owned())),
            _ => self.leave(line, key, values, Why::Unknown),
        }
        Ok(())
    }

    fn remotes(&mut self) -> Result<(Vec<Endpoint>, Protocol), ImportError> {
        let mut remotes = Vec::new();
        let mut first = None;
        for (host, port, protocol, line) in std::mem::take(&mut self.remotes) {
            let here = |problem| ImportError {
                line: Some(line),
                problem,
            };
            let protocol = protocol.or_else(|| self.protocol.clone());
            let protocol = match protocol.as_deref().unwrap_or("udp") {
                name if name.starts_with("udp") => Protocol::Udp,
                name if name.starts_with("tcp") && !name.ends_with("server") => Protocol::Tcp,
                other => {
                    return Err(here(bad(
                        "proto",
                        format_args!("unknown protocol {}", shown(other)),
                    )));
                }
            };
            let port = port
                .or_else(|| self.port.clone())
                .unwrap_or_else(|| USUAL_PORT.to_owned());
            let text = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let endpoint = Endpoint::try_from(text).map_err(|error| here(bad("remote", error)))?;
            if *first.get_or_insert(protocol) == protocol {
                if !remotes.contains(&endpoint) {
                    remotes.push(endpoint);
                }
            } else {
                self.leave(line, "remote", &[endpoint.to_string()], Why::Unknown);
            }
        }
        let missing = ImportError {
            line: None,
            problem: Problem::Missing("remote"),
        };
        Ok((remotes, first.ok_or(missing)?))
    }

    fn finish(mut self, name: Name, group: Option<Name>) -> Result<Imported, ImportError> {
        let whole = |problem| ImportError {
            line: None,
            problem,
        };
        let (remotes, protocol) = self.remotes()?;
        let mut texts = BTreeMap::new();
        let mut take = |name| self.blocks.remove(name);
        let authorities = take("ca").unwrap_or_default().to_string();
        let extra = take("extra-certs").unwrap_or_default();
        let certificate = take("cert").map(|own| format!("{}{}", *own, *extra));
        if let Some(key) = take("key") {
            if certificate.is_none() {
                return Err(whole(Problem::Missing("cert")));
            }
            texts.insert(Purpose::PrivateKey, SecretText::new(key.to_string()));
        } else if certificate.is_some() {
            return Err(whole(Problem::Missing("key")));
        }
        for (name, hidden) in [
            ("tls-auth", Hidden::Signed(self.direction)),
            ("tls-crypt", Hidden::Encrypted),
            ("tls-crypt-v2", Hidden::Own),
        ] {
            if let Some(key) = take(name) {
                self.hidden = Some(hidden);
                texts.insert(Purpose::TunnelKey, SecretText::new(key.to_string()));
            }
        }
        if let Some(pair) = take("auth-user-pass") {
            self.signs_in = true;
            let mut lines = pair.lines().map(str::trim).filter(|line| !line.is_empty());
            for purpose in [Purpose::User, Purpose::Password] {
                if let Some(line) = lines.next() {
                    texts.insert(purpose, SecretText::new(line.to_owned()));
                }
            }
        }
        let fingerprints = take("peer-fingerprint").unwrap_or_default();
        let fingerprints = fingerprints
            .split_whitespace()
            .map(|text| Fingerprint::try_from(text.to_owned()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| whole(bad("peer-fingerprint", error)))?;
        let revoked = take("crl-verify").map(|list| list.to_string());
        let user = texts
            .remove(&Purpose::User)
            .map(|user| user.text().to_owned());
        let openvpn = OpenVpn {
            remotes,
            protocol,
            authorities,
            fingerprints,
            revoked,
            newest_only: self.newest_only,
            certificate,
            ciphers: self.allowed().map_err(whole)?,
            server_name: self.server_name,
            server_only: self.server_only,
            signs_in: self.signs_in,
            user,
            code: self.code,
            hidden: self.hidden,
            digest: self.digest,
            framing: self.framing,
            options: self.options,
            own_routes: self.own_routes,
            ignored: self.ignored,
        };
        let key = |purpose| texts.get(&purpose).map(SecretText::text);
        session::fits(&openvpn, key(Purpose::PrivateKey), key(Purpose::TunnelKey))
            .map_err(|reason| whole(bad("the file", reason)))?;
        let profile = Profile::new(
            name,
            group,
            Offer::default(),
            Kind::OpenVpn(Box::new(openvpn)),
        )?;
        Ok(Imported {
            profile,
            secrets: Secrets::Texts(texts),
            left_out: self.left_out,
        })
    }

    /// The ciphers that both the file and this program allow. Empty for the usual ones.
    fn allowed(&self) -> Result<Vec<String>, Problem> {
        let known = |name: &String| Some(Cipher::named(name)?.name().to_owned());
        if !self.ciphers.is_empty() {
            let mut allowed: Vec<String> = self.ciphers.iter().filter_map(known).collect();
            allowed.dedup();
            if allowed.is_empty() {
                return Err(Problem::Unsupported(shown(&self.ciphers.join(":"))));
            }
            return Ok(allowed);
        }
        // A single cipher is what old servers have. Newer ones choose a better one.
        let Some(single) = self.cipher.as_ref().and_then(known) else {
            return Ok(Vec::new());
        };
        let usual = crate::data::USUAL
            .iter()
            .map(|cipher| cipher.name().to_owned());
        let mut allowed: Vec<String> = usual.collect();
        if allowed.contains(&single) {
            return Ok(Vec::new());
        }
        allowed.push(single);
        Ok(allowed)
    }
}

fn direction(text: &str) -> Result<bool, Problem> {
    match text {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(bad("key-direction", "it is 0 or 1")),
    }
}
