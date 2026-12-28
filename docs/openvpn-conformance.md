# OpenVPN: what is checked, and by which test

The client is written for this program. This table says what it takes and what it refuses, where that is in the code, and which test shows it. Everything is compared with OpenVPN 2.6. Paths are in `crates/tunnelrow-openvpn`, unless another crate is named.

Tests:

- `server`: `tests/server.rs`, the client against a server that says anything. No network.
- `hostile`: `tests/hostile.rs`, files and messages of somebody who means harm.
- `live`: `live/openvpn`, against OpenVPN 2.4, 2.5 and 2.6. CI has 2.6 only.
- `checks`: `live/openvpn-checks`. Each file goes to OpenVPN 2.6 as well, and the test compares both.
- `fuzz`: the targets in `fuzz`, every week.

## Who the server is

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| An authority of the file vouches for it | `trust.rs` `vouched` | `checks` a certificate that is right | `checks` another authority |
| It has not expired, and counts already | `trust.rs` `vouched` | the same | `checks` one that has expired, one that does not count yet |
| The authority has not expired either | `trust.rs` `vouched` | the same | `server` `who_vouches_for_the_server_has_to_count_today`, `checks` |
| Others may stand in between. One in `<ca>` that is not at the top only leads there | `trust.rs` `config` | `checks` one through an authority in between | `server` `one_that_others_vouch_for_is_no_top` |
| `remote-cert-tls server`: use of the key and purpose, on the server itself | `trust.rs` `is_as_expected` | `server` `a_certificate_has_to_be_one_for_servers_when_the_file_says_so`, `checks` | the same tests |
| `remote-cert-eku` for servers, `ns-cert-type server` | `import.rs` `take` | the same | Any other value: `hostile` `a_file_runs_nothing_and_opens_nothing` |
| A certificate that is only for clients is never taken | `trust.rs` `vouched` | - | `checks` one for clients, `live` |
| `verify-x509-name` with `name`, `name-prefix` and `subject`. The last common name counts | `trust.rs` `subject` | `server` `the_name_of_the_server_is_compared_as_the_file_says`, `checks` | the same tests |
| `peer-fingerprint` | `trust.rs` `verify_server_cert` | `checks` the fingerprint of the file | `checks` another fingerprint, `server` `what_the_file_does_not_allow_does_not_connect` |
| `crl-verify`, on every step up to the top, and only while the list is new enough | `trust.rs` `vouched` | `server` `nobody_on_the_way_to_the_top_may_be_revoked_or_unknown_to_a_list`, `checks` | the same tests, `live` |
| RSA with 2048 bits or a curve, SHA-256 or better | `trust.rs` `weak` | `live` RSA and a curve for the client | `checks` 1024 bits, SHA-1, MD5 |
| Without any check of the server the import warns | `import.rs` `finish` | `hostile` `a_file_is_warned_about_when_any_server_would_do` | - |
| Name and password only go to a server that was checked | `channel.rs` `read` | `server` `connects_and_carries_packets_both_ways` | `server` `meets`, for every refusal |

## The control channel

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| TLS 1.2 or newer, or only 1.3 with `tls-version-min 1.3` | `trust.rs` `config` | `server` `only_the_newest_tls_when_the_file_says_so`, `live` | the same test. TLS 1.1: **no test**, the library has none |
| `tls-auth`, `tls-crypt`, `tls-crypt-v2`: nothing passes that is changed or comes twice | `wrap.rs` `open` | `live` all three, `wrap.rs` `only_the_other_side_opens_it_and_only_once` | the same test in `wrap.rs` |
| Numbers of messages in a window, each once | `wrap.rs` `Window` | `wrap.rs` `a_window_takes_each_number_once` | the same |
| Only the address of the server is heard | `session.rs` `inbound` | `server` `only_its_server_is_heard_and_only_about_this_session` | the same |
| An acknowledgement counts for our own session only | `channel.rs` `acknowledged` | the same | the same |
| One forged message costs a new try, and not the VPN | `session.rs` `handle` | `server` `one_forged_message_is_not_the_end` | - |
| Texts and what waits have an end | `channel.rs` `MOST_TEXT`, `MOST_WAITING` | `server` `a_text_without_an_end_is_not_kept` | the same. Messages far ahead of their turn: only `hostile` `no_message_breaks_a_session` and `fuzz` |
| A server that is silent, or cannot be trusted, makes room for the next | `session.rs` `again` | `hostile` `a_silent_server_makes_room_for_the_next_and_the_pauses_grow`, `server` `a_server_that_cannot_be_taken_makes_room_for_the_next`, `checks` | - |
| New keys in time, and before the numbers of packets run out | `session.rs` `act` | `live` nothing is lost while keys change, `server` `new_keys_come_before_the_numbers_of_packets_run_out` | - |
| `AUTH_FAILED` asks again, says why, and never repeats a wrong password | `session.rs` `refused` | - | `server` `refusals_are_asked_about_and_never_repeated`, `live` |
| A password that was kept and is refused is taken out of the file with keys | `tunnelrow` `drivers.rs` `heard` | `live` a password that works is kept | `live` one that is refused is kept no longer |
| `AUTH_FAILED` with `TEMP`, or about ciphers: tries again later and keeps the password | `session.rs` `refused`, `later` | `server` `a_refusal_that_is_not_about_the_password_keeps_it` | - |
| A password that gets no answer is sent three times | `session.rs` `begin` | - | `server` `a_password_without_an_answer_is_sent_three_times` |
| Nobody answers: it goes on and says so | `session.rs` `silence` | `server` `it_says_that_nobody_answers` | - |
| `AUTH_PENDING`, `CR_TEXT`, `WEB_AUTH`, `CRV1`, `static-challenge` | `session.rs` `heard`, `secret` | `server` `a_server_asks_while_it_waits`, `a_server_can_ask_for_more_and_end_it`, `live` | - |
| `HALT` ends it, `RESTART` begins anew | `session.rs` `heard` | `server` `a_server_can_ask_for_more_and_end_it`, `options_come_in_parts_and_a_token_takes_the_place_of_the_password` | - |

## Packets

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| AES in GCM, ChaCha20, and AES in CBC with a signature | `data.rs` `open` | `data.rs` `a_packet_comes_out_once_and_unchanged`, `live` | Changed, cut or twice: the same test |
| Only a cipher that the file allows. `none`, `BF-CBC` and other old ones never | `session.rs` `keys`, `import.rs` `allowed` | `live` CBC with 2.4 and 2.5 | `server` `what_the_file_does_not_allow_does_not_connect`, `hostile` |
| Packets come out only when keys are agreed on | `session.rs` `inbound` | `server` | `hostile` `no_message_breaks_a_session`, `fuzz` `greeting` |
| Nothing is compressed. LZO and LZ4 of the server are opened up to 64 kB | `data.rs` `unframe`, `lzo.rs` | `lzo.rs` `opens_what_the_library_made`, `data.rs` `the_mark_goes_on_and_off`, `live` LZO. LZ4 against a real server: **no test** | the same, `fuzz` `lzo` |
| `ping` and `ping-restart` notice a server that is gone. More than a day counts as a day | `push.rs` `take`, `session.rs` `act` | `server` `a_server_that_goes_silent_is_lost_and_tried_again`, `live` | `server` `a_number_that_is_too_large_breaks_nothing`, `push.rs` `times_have_an_end` |

## What a server pushes

| Requirement | Code | Taken | Refused |
|---|---|---|---|
| Addresses, routes, `redirect-gateway`, DNS, MTU | `push.rs` `take` | `push.rs` `reads_what_a_server_says`, `live` | `push.rs` `nonsense_changes_nothing`, `fuzz` `options` |
| Scripts, files, environment, plugins: never | `push.rs` `take` | - | `server` `no_script_or_file_of_a_server_is_known` |
| An option is read as OpenVPN reads it: spaces, quotes, capitals, remarks | `import.rs` `words` | `server` `no_spelling_gets_around_a_filter`, `checks` every spelling is read as OpenVPN reads it | the same |
| A list with characters that nobody can see is not taken | `session.rs` `heard` | - | `server` `options_with_characters_that_nobody_sees_are_not_taken`, `checks` |
| `pull-filter` with `accept`, `ignore` and `reject`, the first that fits, in every spelling | `session.rs` `pushed` | `server` `a_filter_of_the_file_decides_about_what_the_server_says` | the same, `no_spelling_gets_around_a_filter`, `checks` |
| A `route` with a name goes directly. In a file it is named, from a server it is **not said** | `push.rs` `is_route` | - | `hostile` `a_route_that_cannot_be_read_is_named` |
| `route-nopull` | `session.rs` `pushed` | - | `server` `routes_of_the_server_are_left_when_the_file_has_its_own` |
| `net_gateway` only takes away what this VPN carries, never what another one does | `tunnelrow-core` `plan.rs` | `plan.rs` `a_vpn_leaves_out_only_parts_of_its_own_networks` | `plan.rs` `what_one_vpn_leaves_out_stays_with_the_other`, `another_vpn_never_opens_what_was_held` |
| What was held stays held until the user agrees, with a server that comes back and after a new start | `tunnelrow` `agree.rs` `keep` | `agree.rs` `what_was_held_stays_held`, `nothing_that_was_held_opens`, `checks` | the same |
| The same for domains that the server names no more | `tunnelrow` `agree.rs` `keep` | `agree.rs` `domains_stay_until_the_user_agrees`, `checks`, also after a crash | the same |
| A yes is for the list with its number. A list that changed is a new question | `tunnelrow` `agree.rs` `ask_changes`, `change` | `agree.rs` `a_long_list_says_how_long_it_is`, `checks` | `checks` a yes to the one before does nothing |
| What the file names is held before the server answers, with the questions for names | `push.rs` `of_file`, `tunnelrow` `network.rs` | `hostile` `a_file_says_what_it_holds_before_anybody_connects` | `checks` nothing of it was on the wire, also no question to a server for names in the local network |
| Domains next to a VPN that carries everything: only after a yes, which is known after a restart | `tunnelrow` `agree.rs` `wishes`, `store.rs` | `checks`, with a stand-in for `resolvectl`, `store.rs` `what_ended_and_what_was_offered_is_known_after_a_restart` | the same. With `systemd-resolved` itself and on macOS: **no test** |
| All names of an ending that belongs to everybody: never | `tunnelrow` `agree.rs` `is_public` | `agree.rs` `names_that_belong_to_everybody` | the same, `checks` |

## Options of a file

| Option | What happens | Test |
|---|---|---|
| `up`, `down`, `route-up` and all other scripts | Never run. Named | `hostile` `a_file_runs_nothing_and_opens_nothing`, `live` |
| `tls-verify`, `plugin`, `tls-export-cert`, `remote-cert-ku`, `verify-hash`, `x509-username-field`, `capath`, `tls-remote`, `x509-track`, `tls-cert-profile suiteb` | Refused: a check of the server that is not done here | `hostile`, the same test |
| `secret`, `dev tap`, `fragment`, `http-proxy`, `socks-proxy`, `pkcs12`, `pkcs11-id`, `cryptoapicert`, `auth MD5` | Refused: not possible | the same |
| `setenv opt` | Read as the option itself, with the same refusals | `server`, in the tests of the certificate, `hostile` `an_option_inside_itself_has_an_end` |
| `data-ciphers-fallback` | Comes behind the usual ciphers or those of `data-ciphers`, wherever it is | `hostile` `a_fallback_comes_behind_what_is_there` |
| `<connection>` | Each has its own address, port and protocol, and the rest from the file. Other options in it count for the whole file | `hostile` `each_connection_has_its_own_way_and_the_rest_from_the_file`, `checks` |
| `ca`, `cert`, `key` and others as a file | Only from the directory of the file, and only a key or certificate | `live` keys in files of their own, `hostile` |
| A key outside a block | Refused, so that no line of it is shown | `hostile`, the same test as for scripts |
| `redirect-gateway block-local` | Taken without `block-local`, with a warning | `hostile` `a_file_is_warned_about_when_any_server_would_do` |
| Anything that is not known, such as `tls-cipher` | Left out and named | `hostile` `a_file_is_warned_about_when_any_server_would_do` |

## Different from OpenVPN on purpose

- **A missing list.** With `crl-verify` and no list for one of the steps, OpenVPN warns and connects. Here it is refused. `checks` shows both.
- **Quotes around an option.** OpenVPN lets `"route" 10.0.0.0` around `pull-filter ignore "route"`. Here the filter also looks at what the line means. `checks` shows both.
- **A key of 1024 bits** is refused. OpenVPN takes it in its usual profile. `checks` shows both.
- **A server that comes back with fewer routes.** OpenVPN lets the rest go directly. Here the user is asked.
- **An address with both protocols.** The first one is used, and the import says so.
- **`float`.** The address of a server never changes while it is connected. The next try finds it.
- **A password that gets no answer** three times ends it, instead of being sent for ever. A server that refuses a client without a password ends it at once.
- **`block-local` of a server** is not done. The local network stays reachable, as with every VPN here.
- **`block-outside-dns`** has no effect of its own. A VPN that carries everything holds the questions for names anyway. One that carries only some networks does not.

## Not known

- Which endings belong to everybody comes from the public suffix list in the program. An ending that is newer than the program is taken for a name of its own.
- A connection that moves more than 4 billion packets was only tried by setting the counter.
