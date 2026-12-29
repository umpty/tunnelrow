//! Which word the program may say when. It reads what strangers send, so it may belong to somebody else by now.

/// How many words of one kind are too many depends on the server. Which ones can come next does not.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one thing that was said"
)]
pub(crate) struct Turns {
    browser: bool,
    ready: bool,
    asked: bool,
    listening: bool,
    sent: bool,
    signed_in: bool,
    offered: bool,
    up: bool,
}

impl Turns {
    /// `browser` is true when the user chose to sign in there. Otherwise nobody is sent to one.
    pub(crate) fn new(browser: bool) -> Self {
        Self {
            browser,
            ..Self::default()
        }
    }

    /// False for a word that does not belong here. Then nothing of it counts, and the program has to go.
    pub(crate) fn take(&mut self, word: &str) -> bool {
        if matches!(word, "log" | "detail" | "ended") {
            return true;
        }
        if !self.ready {
            self.ready = word == "ready";
            return self.ready;
        }
        let once = |done: &mut bool| !std::mem::replace(done, true);
        match word {
            "connect" => true,
            _ if self.up => matches!(word, "again" | "up"),
            "address" | "network" | "except" | "dns" | "domains" | "names" | "names-dns"
            | "mtu" => self.offered,
            "up" => {
                self.up = self.offered;
                self.up
            }
            "offer" => self.signed_in && once(&mut self.offered),
            _ if self.signed_in => false,
            "subject" | "issuer" | "until" | "why" => true,
            "password" => !self.browser && once(&mut self.asked),
            "listen" => self.browser && once(&mut self.listening),
            "browser" => self.listening && once(&mut self.asked),
            "sent" => {
                self.sent = self.asked;
                self.sent
            }
            "phone" | "code" => self.sent && !self.browser,
            "signed-in" => {
                self.signed_in = self.sent;
                self.signed_in
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [&str; 29] = [
        "ready",
        "log",
        "detail",
        "ended",
        "connect",
        "subject",
        "issuer",
        "until",
        "why",
        "password",
        "listen",
        "browser",
        "sent",
        "phone",
        "code",
        "signed-in",
        "offer",
        "address",
        "network",
        "except",
        "dns",
        "domains",
        "names",
        "names-dns",
        "mtu",
        "up",
        "again",
        "unknown",
        "",
    ];

    /// Every word that is taken after these.
    fn after(browser: bool, said: &[&str]) -> Vec<&'static str> {
        let takes = |word: &&str| {
            let mut turns = Turns::new(browser);
            for word in said {
                assert!(turns.take(word), "{word}");
            }
            turns.take(word)
        };
        ALL.into_iter().filter(takes).collect()
    }

    #[test]
    fn each_word_has_its_time() {
        let always = ["log", "detail", "ended"];
        let is = |browser, said: &[&str], more: &[&str]| {
            let mut wanted: Vec<&str> = always.iter().chain(more).copied().collect();
            let mut taken = after(browser, said);
            wanted.sort_unstable();
            taken.sort_unstable();
            assert_eq!(taken, wanted, "after {said:?}");
        };
        let seen = ["connect", "subject", "issuer", "until", "why"];
        let with = |more: &[&'static str]| [&seen[..], more].concat();
        is(false, &[], &["ready"]);
        is(true, &["log", "detail"], &["ready"]);
        is(false, &["ready"], &with(&["password"]));
        is(false, &["ready", "password"], &with(&["sent"]));
        let sent = ["ready", "connect", "password", "sent"];
        is(false, &sent, &with(&["sent", "phone", "code", "signed-in"]));
        is(true, &["ready"], &with(&["listen"]));
        is(true, &["ready", "listen"], &with(&["browser"]));
        is(true, &["ready", "listen", "browser"], &with(&["sent"]));
        let signed_in = [&sent[..], &["signed-in"]].concat();
        is(false, &signed_in, &["connect", "offer"]);
        let offer = [
            "address",
            "network",
            "except",
            "dns",
            "domains",
            "names",
            "names-dns",
            "mtu",
            "up",
            "connect",
        ];
        let offered = [&signed_in[..], &["offer"]].concat();
        is(false, &offered, &offer);
        let up = [&offered[..], &["address", "up"]].concat();
        is(false, &up, &["connect", "again", "up"]);
    }
}
