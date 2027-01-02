# FortiGate: what is checked, and by which test

libopenconnect speaks the protocol, in a program of its own. This table says what keeps the user safe around it: what is taken and what is refused, where that is in the code, and which test shows it. `driver.rs`, `process.rs` and `words.rs` are in `crates/tunnelrow-openconnect/src`, and `program` is `openconnect/tunnelrow-openconnect.c`.

Tests:

- `gate`: `crates/tunnelrow-openconnect/tests/gate.rs`, driver and program against a server of the lab, which can also mean harm. `make fortigate`, in CI on Linux.
- `linux`: `live/fortigate-linux`, the service as root, with every packet on the wire. In CI.
- `words`: `crates/tunnelrow-openconnect/tests/program.rs`, small scripts in the place of the program that say what they have no reason to say. On every system, in every test run.
- `systemd`: `live/fortigate-systemd`, the installed service under systemd. In CI.
- `macos`: `live/fortigate-macos`, the installed service. Only on a virtual Mac by hand.

There was no test against a real FortiGate yet.

## The cage of the program

It reads what a server says with code in C, so it is treated as if somebody will take it over. `openconnect/hostile.c` is the same program, which then tries everything below.

| Requirement | Code | Works | Refused |
|---|---|---|---|
| A user of its own for each VPN, without any right of root | `tunnelrow-system` `cage.rs` `enter` | `linux`, `macos` its program has a user of its own | `macos` and `linux` there is nothing that it could do |
| It makes no connection. The service opens each one, only to the server of the profile, and hands it over | `driver.rs` `connect`, `program` `connect` | `gate` `a_password_connects_and_packets_go_both_ways` | the same, for an address, this machine and the service |
| Not more than 16 descriptors | `cage.rs` `limit` | - | `linux`, `macos` there is nothing that it could do |
| It opens, writes and lists no file, also not in `/tmp`, `/var/tmp`, `/dev/shm` and `/proc` | Linux: `cage.rs` `filters`. macOS: `PROFILE` and `JUDGE`, where it can read what belongs to the system | `gate` `a_realm_and_a_client_certificate_reach_the_server`: the certificate is given to it in memory | the same |
| It starts no process or program | `filters`, `PROFILE` | - | the same |
| It names no other program as the receiver of a packet | `filters` `sendto`, `PROFILE` | - | the same, and `linux` nobody heard from it |
| No shared memory, no memory that runs, no `prctl` but for names (Linux) | `filters` | - | `linux`, the same |
| 256 MB, 8 threads, no file. On macOS a watcher ends it at 512 MB or more than 8 threads | `cage.rs` `limit`, `watch` | `macos` no more threads than it may | `linux`, the same. macOS: `live/hostile`, for the same watcher |
| Without its cage it does not go on. On Linux the kernel has to count two filters more than the service has, which has some from systemd. On macOS the system has to say that it refuses the program to connect, to start another one and to write | `cage.rs` `is_closed` | `systemd` the right one connects, `cage.rs` `a_process_without_a_sandbox_is_noticed` | `systemd` a program without its filters does not go on and gets no password, `cage.rs` `filters_are_counted_and_not_only_seen` |
| Each word has its time. Before it is ready only `ready`, `detail`, `log` and `ended` count, and a word at the wrong time ends the program | `turns.rs` | `turns.rs` `each_word_has_its_time`, every test of `gate` | `words` `before_it_is_ready_it_gets_nothing` |
| It fills no disk: 200 lines a minute for each VPN, whatever the word, and on macOS a log that begins anew at 8 MB and keeps the one before | `driver.rs` `bounded`, `tunnelrow` `threads.rs` `turn_over` | `threads.rs` `a_log_that_is_too_large_begins_anew` | `words` `no_word_fills_the_log` |
| It ends with the service | `cage.rs` `alone`, and the end of its socket | - | `linux`, `macos` its program ends with the service |
| A service that sends to a server that stalls does not grow | `process.rs` `give`, `driver.rs` `MOST_WORDS` | `linux` it comes back | `linux` neither program grows by more than 32 MB |

## Who the server is

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| Linux: the list of the system, the name or address, the dates, a key of 2048 bits, and only a certificate for servers | `program` `system_trusts` | `linux` nothing about a certificate that is right | `linux` about one for another address, by an authority with a short key, only for clients, that has run out. `gate` `an_unknown_certificate_is_shown_before_anything_is_sent` |
| macOS: the system judges, with the authorities of the user and of a company | `program` `system_trusts` | By hand against public servers: **no test that runs by itself** | `macos` it asks |
| One that nobody vouches for is shown with its SHA-256, and nothing is sent before a yes | `program` `check_certificate` | `gate` `an_unknown_certificate_is_shown_before_anything_is_sent` | the same |
| Another one than before that the system does not vouch for is a question again, and says so | `driver.rs` `ask_about` | - | `gate` `a_changed_certificate_is_asked_about_and_gets_no_password` |
| One that the system vouches for is taken without a question, also in place of one that the user trusted | `program` `check_certificate` | `linux` nothing about a certificate that is right | - |
| TLS 1.2 or newer | the library, and OpenSSL without what is older | `gate` `an_older_server_works_too` | TLS 1.1: **no test** |
| One that the user trusts and that has run out is still taken, with a line in the log | `program` `check_certificate` | **no test** | - |
| Whether it was revoked | Linux: not asked. macOS: up to the system | - | **no test** |
| A redirect to another host or port is not followed | `program` `look_up` | - | `gate` `sent_to_another_host_or_port_it_does_not_go` |

## Passwords and codes

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| Each is sent once. A line that breaks after that ends it | `program` `fill_form`, `driver.rs` `explain` | - | `gate` `a_password_is_not_sent_again_when_the_line_breaks`, `a_line_that_breaks_after_a_code_sends_nothing_again` |
| A password goes out once. After that only an answer of the user sends one, until the server took it: after a line that breaks, `off` and `on`, a new start of the service and of the machine. One place decides, one sends, and it is on the disk first | `driver.rs` `kept`, `hand_over`, `tunnelrow` `store.rs` `sending` | `words` `it_gets_the_password_once_and_only_after_that_is_written_down`, `linux` used again without a question once it worked | `linux` switched off and on, a line that breaks. `words` `a_password_without_an_answer_goes_out_once`, `a_password_that_may_be_wrong_is_asked_for`. `store.rs` `what_goes_out_is_on_the_disk_before_the_answer_comes` |
| Only a password that is wrong or has expired is no longer kept | `driver.rs` `explain` | - | `gate` `only_a_wrong_password_is_forgotten` |
| A refused password is asked for with the reason, not sent again, also after a change of network and a new start of the service | `driver.rs` `explain`, `tunnelrow` `drivers.rs` `heard` | - | `gate` `a_wrong_password_is_sent_once_and_then_asked_for`, `linux` a kept password that is refused |
| A refused code is sent once, and only another code is asked for, with the reason. When the server asks again in the same sign-in, no password goes out. When it ended the sign-in, the password that it took goes out by itself once more, and after a second refused code only when the user gives it again | `program` `asks_for_another`, `driver.rs` `refused_code` | `gate` `after_a_wrong_code_only_the_code_is_asked_for_again`, `linux` a mistyped code | `gate` `the_password_goes_out_by_itself_once_more_and_not_twice` |
| A password that the server took before a refused code is not forgotten when it is refused after that. It is asked for | `driver.rs` `explain` | - | `gate` `a_password_that_was_right_before_a_wrong_code_is_not_forgotten` |
| A password counts as taken when the server goes on after it: with a session, or by asking for a code | `driver.rs` `took_password` | `gate` `a_password_worked_when_the_server_goes_on_after_it` | the same, a line that breaks |
| A session that ran out is not started again without the user | `driver.rs` `explain` | - | `gate` `a_session_that_ran_out_is_not_started_again` |
| The service makes the address for the browser from the profile, and only with `--browser` | `driver.rs` `sign_in_at`, `turns.rs` | `gate` `the_browser_signs_in` | `words` `it_sends_nobody_to_a_place_of_its_own` |
| Behind another VPN the connection is ended before that one can go, and nothing is sent after it | `driver.rs` `Connection`, `tunnelrow-system` `socket.rs` `abort` | - | `gate` `behind_another_vpn_nothing_is_left_of_the_connection`, `linux` and `macos` switching off does not show its server either |
| Switching off signs out | `process.rs` `drop`, `program` `sign_out` | `gate` `switching_off_signs_out` | Behind another VPN it does not: see above |
| The browser comes back with one request of one form, while the question stands | `program` `ticket_in` | `gate` `the_browser_signs_in` | the same, eleven other requests |
| A check of the device is named, not answered | `program` `progress` | - | `gate` `a_check_of_the_device_is_named_and_not_answered` |
| Nothing of the traffic, no secret and no name in a log or a reason. The program names a kind and at most a small number, and the words are in the service. In the tunnel the library is not asked for messages at all | `tells.rs`, `program` `tell`, `connect_vpn` | `tells.rs` `kinds_become_words` | `gate` `no_fault_puts_traffic_into_a_log_or_a_reason`, with marked traffic in seven faults and in every form of digits. `words` `nothing_that_it_says_is_in_a_log_or_a_reason`, `tells.rs` `nothing_of_a_text_comes_through`, `linux` nothing of the download is in the log |

## What a server hands out

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| Addresses, networks, exceptions, DNS, size of packets | `words.rs` `take` | `gate` `a_password_connects_and_packets_go_both_ways` | `words.rs` `what_cannot_be_is_counted_and_left_out` |
| Numbers that are too large change nothing | `program`: times are not used | - | `gate` `numbers_that_overflow_change_nothing` |
| Not more than 4096 networks and as many exceptions | `program` `say_offer`, `words.rs` | `gate` `more_networks_than_fit_are_left_out` | the same |
| Data that comes before the tunnel is ready does not end the sign-in | `program` `connect_vpn` | `gate` `data_that_comes_too_early_does_not_end_the_sign_in`, `linux` and `macos` signing in while a download still comes | - |
| Redirects in circles, and an answer without an end | `program` `enough` | `gate` `a_server_without_an_end_gets_no_password_and_is_left`: it goes on when the server behaves | the same |
| An exception takes away what this VPN carries, never what another one does | `tunnelrow-core` `plan.rs` | - | `linux` what the server leaves out stays with the other VPN |
| A new sign-in with fewer networks or domains, also those with a server of their own: what was held stays held until a yes | `tunnelrow` `agree.rs` `keep` | `agree.rs` `what_was_held_stays_held`, `domains_with_a_server_of_their_own_stay_too` | the same |
| `remove` and `--replace` forget a yes | `store.rs` | - | `store.rs` `a_yes_for_networks_goes_with_the_vpn_that_got_it` |
| Next to a VPN for everything, networks that the server names stay with that one until a yes | `agree.rs` `claims` | `linux` with one question | `linux` and what the server of the company wants of it, too. `agree.rs` `a_server_takes_nothing_from_a_vpn_for_everything_by_itself` |
| The same for domains, also those with a server of their own. An ending that belongs to everybody, such as `com`: never | `agree.rs` `wishes` | `macos` nothing of it goes to the server of the company without a yes | `agree.rs` `domains_with_a_server_of_their_own_need_a_yes_too` |
| Within a session the networks stay as they were, whatever the server says when it is back | `program` `connected_again` | `gate` `within_a_session_the_networks_stay` | the same |
| Nothing leaves in the open while the line is down, the service is dead or it starts again | `tunnelrow-core` `plan.rs`, the firewall | `linux`, `macos` it comes back | `linux`, `macos` nothing for the company was on the wire |

## Not there yet

- **Before the first connection** it is not known what belongs in the VPN, so nothing is held.
- **The domain itself on macOS**, for every kind of VPN. See "When a VPN drops" in the README.
- **Not tried:** a real FortiGate, and whether a program that was taken over could send something out through the service of macOS that judges certificates.
