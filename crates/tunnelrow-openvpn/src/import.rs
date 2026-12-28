//! Reading an `.ovpn` file. It is written by a stranger: nothing in it is run, and no other file is opened for it.

use crate::data::{self, Cipher};
use crate::push::{self, Pushed};
use crate::session;
use std::collections::BTreeMap;
use std::fmt;
use tunnelrow_core::import::{ImportError, Imported, LARGEST_FILE, LeftOut, Problem, Why};
use tunnelrow_core::kind::{Fingerprint, Protocol, Purpose};
use tunnelrow_core::profile::{
    By, Digest, Endpoint, Filter, Framing, Hidden, Kind, OpenVpn, Profile, Remote, SecretText,
    Secrets, ServerName, Verdict,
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
    "setenv",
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
    "route-pre-down",
    "route-up",
    "script-security",
    "tls-crypt-v2-verify",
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

/// What cannot be done and must not be passed over in silence. Most of these look at the server, and without them the
/// wrong one would be taken.
const IMPOSSIBLE: &[&str] = &[
    "plugin",
    "tls-export-cert",
    "x509-track",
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

/// A server as the file says it. What is not said comes from the rest of the file.
#[derive(Debug, Clone, Default)]
struct Place {
    host: String,
    port: Option<String>,
    protocol: Option<String>,
    line: usize,
}

#[derive(Default)]
#[expect(clippy::struct_excessive_bools, reason = "each is one line of a file")]
struct Read {
    remotes: Vec<Place>,
    /// The `<connection>` block that is being read, and where it began.
    connection: Option<(usize, Place)>,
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
    fallback: Option<String>,
    server_name: Option<ServerName>,
    server_only: bool,
    names_usage: bool,
    framing: Option<Framing>,
    options: Vec<String>,
    own_routes: bool,
    newest_only: bool,
    filters: Vec<Filter>,
    left_out: Vec<LeftOut>,
}

fn bad(setting: &'static str, reason: impl fmt::Display) -> Problem {
    Problem::Value {
        setting,
        reason: reason.to_string(),
    }
}

/// The words of a line, read as `OpenVPN` does it. `None` when it does not take the line either.
pub(crate) fn words(line: &str) -> Option<Vec<String>> {
    let is_space = |letter: char| letter.is_ascii_whitespace() || letter == '\x0b';
    let mut words: Vec<String> = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut letters = line.chars();
    while let Some(letter) = letters.next() {
        let (letter, is_plain) = if letter == '\\' && quote != Some('\'') {
            let after = letters.next()?;
            if !(is_space(after) || matches!(after, '\\' | '"')) {
                return None;
            }
            (after, true)
        } else {
            (letter, false)
        };
        match (&mut word, quote) {
            (Some(_), Some(mark)) if letter == mark && !is_plain => {
                quote = None;
                words.extend(word.take());
            }
            (Some(_), None) if is_space(letter) && !is_plain => words.extend(word.take()),
            (Some(word), _) => word.push(letter),
            (None, _) if is_space(letter) => {}
            (None, _) if matches!(letter, '#' | ';') => break,
            // A quote only counts at the beginning of a word.
            (None, _) if matches!(letter, '"' | '\'') && !is_plain => {
                quote = Some(letter);
                word = Some(String::new());
            }
            (None, _) => word = Some(String::from(letter)),
        }
    }
    if quote.is_some() {
        return None;
    }
    words.extend(word);
    Some(words)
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
            if tag == "connection" && read.connection.is_none() {
                read.connection = Some((number, Place::default()));
                continue;
            }
            if tag == "/connection"
                && let Some((_, place)) = read.connection.take()
            {
                if place.host.is_empty() {
                    return Err(here(Problem::Missing("remote")));
                }
                read.remotes.push(place);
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
        // A key without its marks would be shown line by line as something that is not known.
        if line.starts_with("-----BEGIN ") {
            let reason = "a key or certificate that is in no block, such as <ca>";
            return Err(here(Problem::Unsupported(reason.to_owned())));
        }
        let words = words(line).ok_or_else(|| {
            here(Problem::Unsupported(
                "a quote without an end, or a single \\".to_owned(),
            ))
        })?;
        if let Some((setting, values)) = words.split_first() {
            read.take(setting.trim_start_matches("--"), values, number, beside)
                .map_err(here)?;
        }
    }
    if let Some((line, _)) = read.connection {
        return Err(ImportError {
            line: Some(line),
            problem: Problem::Missing("the end of the block"),
        });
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

    fn warn(&mut self, line: usize, key: &str, text: &str) {
        self.leave(line, key, &[text.to_owned()], Why::Warning);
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
            "remote" => {
                let place = Place {
                    host: value(0).to_owned(),
                    port: values.get(1).cloned(),
                    protocol: values.get(2).cloned(),
                    line,
                };
                match &mut self.connection {
                    Some((_, inside)) => {
                        *inside = Place {
                            port: place.port.or(inside.port.take()),
                            protocol: place.protocol.or(inside.protocol.take()),
                            ..place
                        };
                    }
                    None => self.remotes.push(place),
                }
            }
            "port" | "rport" => {
                let inside = self.connection.as_mut().map(|(_, inside)| &mut inside.port);
                *inside.unwrap_or(&mut self.port) = Some(value(0).to_owned());
            }
            "proto" | "proto-force" => {
                let inside = self
                    .connection
                    .as_mut()
                    .map(|(_, inside)| &mut inside.protocol);
                *inside.unwrap_or(&mut self.protocol) = Some(value(0).to_owned());
            }
            // Read as the option itself. Only that nobody knows it is no mistake then.
            "setenv" if value(0) == "opt" => {
                let inside = values.get(1..).and_then(<[String]>::split_first);
                // Not one inside another without an end.
                if let Some((key, values)) = inside.filter(|(key, _)| !key.ends_with("setenv")) {
                    return self.take(key.trim_start_matches("--"), values, line, beside);
                }
            }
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
            "data-ciphers-fallback" => self.fallback = Some(value(0).to_owned()),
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
            "remote-cert-tls" => {
                if value(0) != "server" {
                    let reason = format!("remote-cert-tls {}", shown(value(0)));
                    return Err(Problem::Unsupported(reason));
                }
                self.server_only = true;
                self.names_usage = true;
            }
            "remote-cert-eku" => {
                let what = values.join(" ");
                if !["TLS Web Server Authentication", "1.3.6.1.5.5.7.3.1"].contains(&what.as_str())
                {
                    let reason = format!("remote-cert-eku {}", shown(&what));
                    return Err(Problem::Unsupported(reason));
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
            "pull-filter" => {
                let verdict = match value(0) {
                    "accept" => Verdict::Accept,
                    "ignore" => Verdict::Ignore,
                    "reject" => Verdict::Reject,
                    other => {
                        return Err(bad(
                            "pull-filter",
                            format_args!("unknown kind {}", shown(other)),
                        ));
                    }
                };
                let text = value(1).to_owned();
                self.filters.push(Filter { verdict, text });
            }
            "redirect-gateway" if values.iter().any(|word| word == "block-local") => {
                self.warn(
                    line,
                    "redirect-gateway block-local",
                    "the local network can still be reached",
                );
                self.options
                    .push([&[key.to_owned()], values].concat().join(" "));
            }
            "route" | "route-ipv6" if !push::is_route(key, values) => {
                let route = [&[key.to_owned()], values].concat().join(" ");
                self.warn(line, &route, "no address with a mask, so this goes directly. Names are not looked up for routes");
            }
            _ if OPTIONS.contains(&key) => self
                .options
                .push([&[key.to_owned()], values].concat().join(" ")),
            _ if NOTHING.contains(&key) => {}
            _ if SCRIPTS.contains(&key) => self.leave(line, key, values, Why::Script),
            _ if ELSEWHERE.contains(&key) => self.leave(line, key, values, Why::Elsewhere),
            "tls-verify" => return Err(Problem::Program("tls-verify")),
            _ if IMPOSSIBLE.contains(&key) => return Err(Problem::Unsupported(key.to_owned())),
            _ => self.leave(line, key, values, Why::Unknown),
        }
        Ok(())
    }

    fn remotes(&mut self) -> Result<Vec<Remote>, ImportError> {
        let mut remotes: Vec<Remote> = Vec::new();
        for place in std::mem::take(&mut self.remotes) {
            let here = |problem| ImportError {
                line: Some(place.line),
                problem,
            };
            let protocol = place.protocol.or_else(|| self.protocol.clone());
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
            let port = place
                .port
                .or_else(|| self.port.clone())
                .unwrap_or_else(|| USUAL_PORT.to_owned());
            let text = if place.host.contains(':') {
                format!("[{}]:{port}", place.host)
            } else {
                format!("{}:{port}", place.host)
            };
            let endpoint = Endpoint::try_from(text).map_err(|error| here(bad("remote", error)))?;
            match remotes.iter().find(|remote| remote.endpoint == endpoint) {
                None => remotes.push(Remote { endpoint, protocol }),
                // What comes back from an address has to belong to one of them.
                Some(other) if other.protocol != protocol => {
                    let key = format!("remote {endpoint}");
                    self.warn(place.line, &key, "the same address is there with the other protocol, which is the one that is used");
                }
                Some(_) => {}
            }
        }
        if remotes.is_empty() {
            return Err(ImportError {
                line: None,
                problem: Problem::Missing("remote"),
            });
        }
        Ok(remotes)
    }

    fn finish(mut self, name: Name, group: Option<Name>) -> Result<Imported, ImportError> {
        let whole = |problem| ImportError {
            line: None,
            problem,
        };
        let remotes = self.remotes()?;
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
        if self.server_name.is_none() && !self.server_only && fingerprints.is_empty() {
            self.warn(0, "remote-cert-tls", "nothing says which server is the right one, so every certificate of the same authority is taken, but for those that are only for clients");
        }
        let openvpn = OpenVpn {
            remotes,
            authorities,
            fingerprints,
            revoked,
            newest_only: self.newest_only,
            certificate,
            ciphers: self.allowed().map_err(whole)?,
            server_name: self.server_name,
            server_only: self.server_only,
            names_usage: self.names_usage,
            signs_in: self.signs_in,
            user,
            code: self.code,
            hidden: self.hidden,
            digest: self.digest,
            framing: self.framing,
            options: self.options,
            own_routes: self.own_routes,
            filters: self.filters,
        };
        let key = |purpose| texts.get(&purpose).map(SecretText::text);
        session::fits(&openvpn, key(Purpose::PrivateKey), key(Purpose::TunnelKey))
            .map_err(|reason| whole(bad("the file", reason)))?;
        let profile = Profile::new(
            name,
            group,
            Pushed::of_file(&openvpn.options),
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
        let usual: Vec<String> = data::USUAL
            .iter()
            .map(|cipher| cipher.name().to_owned())
            .collect();
        let mut allowed: Vec<String> = self.ciphers.iter().filter_map(known).collect();
        if self.ciphers.is_empty() {
            allowed.clone_from(&usual);
            // A single cipher is what old servers have. Newer ones choose a better one.
            allowed.extend(self.cipher.as_ref().and_then(known));
        } else if allowed.is_empty() {
            return Err(Problem::Unsupported(shown(&self.ciphers.join(":"))));
        }
        allowed.extend(self.fallback.as_ref().and_then(known));
        let mut seen = Vec::new();
        allowed.retain(|name| {
            let is_new = !seen.contains(name);
            seen.push(name.clone());
            is_new
        });
        Ok(if allowed == usual {
            Vec::new()
        } else {
            allowed
        })
    }
}

fn direction(text: &str) -> Result<bool, Problem> {
    match text {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(bad("key-direction", "it is 0 or 1")),
    }
}
