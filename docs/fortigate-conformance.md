# FortiGate: what is checked, and by which test

libopenconnect speaks the protocol, in a program of its own. This table says what keeps the user safe around it: what is taken and what is refused, where that is in the code, and which test shows it. `driver.rs`, `process.rs` and `words.rs` are in `crates/tunnelrow-openconnect/src`, and `program` is `openconnect/tunnelrow-openconnect.c`.

Tests:

- `gate`: `crates/tunnelrow-openconnect/tests/gate.rs`, driver and program against a server of the lab, which can also mean harm. `make fortigate`, in CI on Linux.
- `linux`: `live/fortigate-linux`, the service as root, with every packet on the wire. In CI.
- `macos`: `live/fortigate-macos`, the installed service. Only on a virtual Mac by hand.

There was no test against a real FortiGate yet.

## The cage of the program

It reads what a server says with code in C, so it is treated as if somebody will take it over. `openconnect/hostile.c` is the same program, which then tries everything below.

| Requirement | Code | Works | Refused |
|---|---|---|---|
| A user of its own for each VPN, without any right of root | `tunnelrow-system` `cage.rs` `enter` | `linux`, `macos` its program has a user of its own | `macos` and `linux` there is nothing that it could do |
| It makes no connection. The service opens each one, only to the server of the profile, and hands it over | `driver.rs` `connect`, `program` `connect` | `gate` `a_password_connects_and_packets_go_both_ways` | the same, for an address, this machine and the service |
| It opens, writes and lists no file, also not in `/tmp`, `/var/tmp`, `/dev/shm` and `/proc` | Linux: `cage.rs` `filters`. macOS: `PROFILE` and `JUDGE`, where it can read what belongs to the system | `gate` `a_realm_and_a_client_certificate_reach_the_server`: the certificate is given to it in memory | the same |
| It starts no process or program | `filters`, `PROFILE` | - | the same |
| It names no other program as the receiver of a packet | `filters` `sendto`, `PROFILE` | - | the same, and `linux` nobody heard from it |
| No shared memory, no memory that runs, no `prctl` but for names (Linux) | `filters` | - | `linux`, the same |
| 256 MB, 8 threads, 16 descriptors, no file. On macOS a watcher ends it at 512 MB or more than 8 threads | `cage.rs` `limit`, `watch` | `macos` no more threads than it may | `linux`, the same. macOS: `live/hostile`, for the same watcher |
| Without its cage it does not go on, and nothing secret goes over before the system confirms it | `process.rs` `is_closed`, `driver.rs` `word` | - | `linux`, `macos` without its cage it does not go on, without a password |
| It ends with the service | `cage.rs` `alone`, and the end of its socket | - | `linux`, `macos` its program ends with the service |
| A service that sends to a server that stalls does not grow | `process.rs` `give`, `driver.rs` `MOST_WORDS` | `linux` it comes back | `linux` neither program grows by more than 32 MB |

## Who the server is

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| Linux: the list of the system, the name or address, the dates, a key of 2048 bits, and only a certificate for servers | `program` `system_trusts` | `linux` nothing about the certificate | `linux` one for clients is not for a server. `gate` `an_unknown_certificate_is_shown_before_anything_is_sent` |
| macOS: the system judges, with the authorities of the user and of a company | `program` `system_trusts` | By hand against public servers: **no test that runs by itself** | `macos` it asks |
| One that nobody vouches for is shown with its SHA-256, and nothing is sent before a yes | `program` `check_certificate` | `gate` `an_unknown_certificate_is_shown_before_anything_is_sent` | the same |
| Another one than before is a question again, and says so | `driver.rs` `ask_about` | - | `gate` `a_changed_certificate_is_asked_about_and_gets_no_password` |
| One that the user trusts and that has run out is still taken, with a line in the log | `program` `check_certificate` | **no test** | - |
| Whether it was revoked | Linux: not asked. macOS: up to the system | - | **no test** |
| A redirect to another host or port is not followed | `program` `look_up` | - | `gate` `sent_to_another_host_or_port_it_does_not_go` |

## Passwords and codes

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| Each is sent once. A line that breaks after that ends it | `program` `fill_form`, `driver.rs` `explain` | - | `gate` `a_password_is_not_sent_again_when_the_line_breaks` |
| A refused password is forgotten and asked for, not sent again, also after a change of network and a new start of the service | `driver.rs` `explain`, `tunnelrow` `drivers.rs` `heard` | - | `gate` `a_wrong_password_is_sent_once_and_then_asked_for`, `linux` a kept password that is refused |
| A refused code ends it | `program` `fill_form` | `gate` `a_code_is_the_second_step` | `gate` `a_wrong_code_ends_it` |
| A session that ran out is not started again without the user | `driver.rs` `explain` | - | `gate` `a_session_that_ran_out_is_not_started_again` |
| The browser comes back with one request of one form, while the question stands | `program` `ticket_in` | `gate` `the_browser_signs_in` | the same, eleven other requests |
| A check of the device is named, not answered | `program` `progress` | - | `gate` `a_check_of_the_device_is_named_and_not_answered` |
| No secret, name or address inside in the log | `program` `note` | - | every test of `gate`, `linux`, `macos` |

## What a server hands out

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| Addresses, networks, exceptions, DNS, size of packets | `words.rs` `take` | `gate` `a_password_connects_and_packets_go_both_ways` | `words.rs` `what_cannot_be_is_counted_and_left_out` |
| Numbers that are too large change nothing | `program`: times are not used | - | `gate` `numbers_that_overflow_change_nothing` |
| Not more than 4096 networks and as many exceptions | `program` `say_offer`, `words.rs` | `gate` `more_networks_than_fit_are_left_out` | the same |
| Redirects in circles, and an answer without an end | `program` `enough` | `gate` `a_server_without_an_end_gets_no_password_and_is_left`: it goes on when the server behaves | the same |
| An exception takes away what this VPN carries, never what another one does | `tunnelrow-core` `plan.rs` | - | `linux` what the server leaves out stays with the other VPN |
| A name without a dot, such as `com`, is not taken. `co.uk` is: see below | `words.rs` `named` | - | `words.rs` `a_top_level_domain_is_not_taken`, `gate` |
| Within a session the networks stay as they were, whatever the server says when it is back | `program` `connected_again` | `gate` `a_cut_line_comes_back_without_a_password` | - |
| Nothing leaves in the open while the line is down, the service is dead or it starts again | `tunnelrow-core` `plan.rs`, the firewall | `linux`, `macos` it comes back | `linux`, `macos` nothing for the company was on the wire |

## Not there yet

- **A new sign-in with fewer networks.** What the server does not name any more then goes directly, without a question.
- **Domains next to a VPN that carries everything.** The server gets the questions for the domains that it names, without a yes of the user, and also those for an ending such as `co.uk`.
- **A network that the server names.** As with every kind, the longest network wins. A server that names an address takes its traffic from a VPN that carries everything. `tunnelrow which` shows it, and a rule of the user counts more.
- **Before the first connection** it is not known what belongs in the VPN, so nothing is held.
- **A service that is killed** between a kept password and the answer to it sends that password once more when it starts again.
