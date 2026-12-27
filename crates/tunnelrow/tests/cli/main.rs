//! The program as somebody types it, on a machine without the service.

use std::io::Write;
use std::process::{Command, Output, Stdio};

fn run(arguments: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tunnelrow"))
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the program starts");
    // A wrong invocation ends before it reads.
    let _ = child
        .stdin
        .take()
        .expect("an input")
        .write_all(input.as_bytes());
    child.wait_with_output().expect("the program ends")
}

fn said(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_and_version_work() {
    for arguments in [
        &["--help"][..],
        &["-h"],
        &["--version"],
        &["import", "--help"],
    ] {
        assert_eq!(run(arguments, "").status.code(), Some(0), "{arguments:?}");
    }
    let help = String::from_utf8(run(&["--help"], "").stdout).unwrap();
    assert!(
        help.contains("Example:") && help.contains("Exit codes:"),
        "{help}"
    );
}

#[test]
fn wrong_usage_is_2_and_names_what_is_right() {
    let output = run(&["statsu"], "");
    assert_eq!(output.status.code(), Some(2));
    assert!(said(&output).contains("status"), "{}", said(&output));
    for arguments in [&["on"][..], &["off"], &["on", "a\u{202e}b"], &["import"]] {
        assert_eq!(run(arguments, "").status.code(), Some(2), "{arguments:?}");
    }
}

#[test]
fn without_the_service_it_says_how_to_get_it() {
    if tunnelrow_client::places::socket().exists() {
        return;
    }
    let output = run(&["status"], "");
    assert_eq!(output.status.code(), Some(1));
    if cfg!(unix) {
        assert!(
            said(&output).contains("sudo tunnelrow service install"),
            "{}",
            said(&output)
        );
    }
}

#[test]
fn a_bad_file_is_named_and_shows_no_key() {
    let key = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U=";
    let file = format!("[Interface]\nPrivateKey = {key}x\n");
    let output = run(&["import", "-", "--name", "home"], &file);
    assert_eq!(output.status.code(), Some(1));
    let said = said(&output);
    assert!(
        said.contains("line 2: PrivateKey: a key is 32 bytes in base64")
            && !said.contains(&key[..12]),
        "{said}"
    );
    let output = run(&["import", "-"], "");
    assert!(String::from_utf8_lossy(&output.stderr).contains("--name"));
    let output = run(&["import", "/no/such\u{1b}[31m"], "");
    assert!(!String::from_utf8_lossy(&output.stderr).contains('\u{1b}'));
}

#[test]
fn a_folder_without_files_is_not_a_success() {
    let place = tempfile::tempdir().unwrap();
    std::fs::write(place.path().join("client.txt"), "client\n").unwrap();
    let output = run(&["import", place.path().to_str().unwrap()], "");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        said(&output).contains("client.txt: not a file of a VPN, left out"),
        "{}",
        said(&output)
    );
}

#[test]
fn a_network_is_written_the_right_way() {
    let output = run(&["rule", "add", "10.9.1.1/16", "--to", "work"], "");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        said(&output).contains("the network is 10.9.0.0/16"),
        "{}",
        said(&output)
    );
    assert_eq!(
        run(&["rule", "add", "example.com", "--to", "work"], "")
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run(&["chain", "add", "both", "one"], "").status.code(),
        Some(2)
    );
}

#[cfg(unix)]
#[test]
fn what_needs_root_says_so() {
    if std::fs::File::open("/etc/shadow").is_ok() {
        return;
    }
    for arguments in [
        &["service", "install", "--owner", "1"][..],
        &["service", "uninstall"],
        &["service", "repair"],
    ] {
        let output = run(arguments, "");
        assert_eq!(output.status.code(), Some(1));
        assert!(said(&output).contains("sudo"), "{}", said(&output));
    }
}

#[test]
fn completions_are_written() {
    let output = run(&["completions", "zsh"], "");
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("#compdef tunnelrow")
    );
}
