//! What the program may put in a log or in a reason. It holds the traffic of the user, so no text of it gets there: it
//! names a kind, sometimes with a number, and the words for it are here.

/// Faults by the word of the program.
const FAULTS: [(&str, &str); 26] = [
    (
        "address-refused",
        "the server does not take the address that it gave",
    ),
    ("answer-broke", "the line broke during an answer"),
    ("bad-settings", "the settings of the server cannot be read"),
    ("bad-tunnel", "what comes out of the tunnel cannot be read"),
    ("circles", "it sends in circles"),
    (
        "client-refused",
        "the server does not take the certificate of this client",
    ),
    ("empty", "the answer was empty"),
    ("endless", "it sends without an end"),
    ("greeting", "no encrypted connection was agreed on"),
    ("line-broke", "the line broke"),
    ("no-certificate", "its certificate cannot be read"),
    ("no-thread", "its program got no thread"),
    ("no-tunnel", "the tunnel was not agreed on"),
    ("no-way-back", "it could not be reached again"),
    ("not-http", "it does not speak as a web server does"),
    ("not-tls", "it does not speak TLS"),
    (
        "not-signed-out",
        "the server did not confirm that it signed out",
    ),
    ("other", "an error of libopenconnect"),
    ("redirect", "it sends to a place that is not on the web"),
    ("refused-page", "the server refused a page"),
    ("server-ends", "the server ended the tunnel"),
    ("session-over", "the session is over"),
    (
        "session-refused",
        "the server does not take the session any more",
    ),
    ("silent", "the server is silent"),
    ("tls", "an error of TLS"),
    ("tls-alert", "the server ended the encrypted connection"),
];

const PAGES: [&str; 8] = [
    "another page",
    "the page to sign in",
    "the answer to the sign-in",
    "the page to sign out",
    "the settings of the tunnel",
    "the tunnel",
    "the answer of the browser",
    "the page for the check of the device",
];

const LONGEST_WORD: usize = 64;

fn fault(word: &str) -> Option<&'static str> {
    FAULTS
        .iter()
        .find_map(|(known, text)| (*known == word).then_some(*text))
}

/// The line for the log. `None` for what the program has no reason to say.
pub(crate) fn line(value: &str) -> Option<String> {
    let (kind, rest) = value.split_once(' ').unwrap_or((value, ""));
    if kind == "fault" {
        return fault(rest).map(str::to_owned);
    }
    let number: usize = rest.parse().ok()?;
    Some(match (kind, number) {
        ("request", page) => format!("asks for {}", PAGES.get(page)?),
        ("answer", 100..=599) => format!("answer {number}"),
        ("encrypted", 12 | 13) => format!("encrypted with TLS 1.{}", number - 10),
        ("certificate", 0) => "nobody vouches for the certificate".to_owned(),
        ("certificate", 1) => "the certificate is trusted".to_owned(),
        ("certificate", 2) => "the certificate that the user trusts has run out".to_owned(),
        ("signed-out", 1) => "signed out".to_owned(),
        _ => return None,
    })
}

/// More about a reason: a fault from above, or a word of a `FortiGate` such as `sslvpn_login_permission_denied`.
pub(crate) fn detail(value: &str) -> &str {
    let is_word = value.len() <= LONGEST_WORD
        && value.starts_with("sslvpn_")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_');
    if is_word {
        value
    } else {
        fault(value).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn kinds_become_words() {
        assert_eq!(
            line("request 2").unwrap(),
            "asks for the answer to the sign-in"
        );
        assert_eq!(line("answer 302").unwrap(), "answer 302");
        assert_eq!(line("encrypted 13").unwrap(), "encrypted with TLS 1.3");
        assert_eq!(line("fault silent").unwrap(), "the server is silent");
        for bad in [
            "",
            "more",
            "fault",
            "fault x",
            "request 8",
            "answer 99",
            "answer 1000",
            "answer 2 x",
            "certificate 3",
            "request -1",
        ] {
            assert_eq!(line(bad), None, "{bad}");
        }
        assert_eq!(
            detail("sslvpn_login_permission_denied"),
            "sslvpn_login_permission_denied"
        );
        assert_eq!(detail("circles"), "it sends in circles");
        for bad in [
            "",
            "GET /private",
            "sslvpn_ password",
            "sslvpn_9",
            "10.9.0.7",
        ] {
            assert_eq!(detail(bad), "", "{bad}");
        }
    }

    proptest! {
        #[test]
        fn nothing_of_a_text_comes_through(text in "(fault|request|answer|certificate|log)? ?\\PC{0,40}") {
            if let Some(line) = line(&text) {
                let number: String = line.chars().filter(char::is_ascii_digit).collect();
                prop_assert!(number.len() <= 3);
                let known = FAULTS.iter().any(|(_, known)| *known == line);
                prop_assert!(known || text.split(' ').nth(1).is_some_and(|rest| rest.parse::<usize>().is_ok()));
            }
            let detail = detail(&text);
            prop_assert!(detail.is_empty() || FAULTS.iter().any(|(_, known)| *known == detail));
        }
    }
}
