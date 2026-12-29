# L2TP over IPsec: what has to be so, and what shows it

For everybody who wants to check this part. Each row has a rule that matters for safety, where it is in the code, a test in which the right thing is accepted, and one in which the wrong thing is refused.

Tests without a place are in `crates/tunnelrow-lab/tests/l2tp.rs`, against a server of our own that can do one thing wrong at a time. Those marked `esp`, `suite`, `wire`, `password`, `ppp` and `tunnel` are at the end of the file with that name in `crates/tunnelrow-ipsec/src` or `crates/tunnelrow-l2tp/src`. "Real servers" is `live/l2tp`, against strongSwan, Libreswan, xl2tpd, pppd and accel-ppp.

Most checks were taken out of the code once, one at a time, to see that a test fails. Those are marked with a star.

## IKE version 1: RFC 2407, 2408, 2409 and 3706

Everything is in `crates/tunnelrow-ipsec/src/ikev1.rs`.

| Rule | Code | Accepted | Refused |
|---|---|---|---|
| Only main mode. Aggressive mode would show a hash of the secret to everybody | `agree`, `First::new` | `it_connects_and_says_what_it_was_given` | `one_forged_message_ends_nothing` (an answer of aggressive mode) |
| The server takes one of the offers as it is \* | `First::choice` | the same | `a_server_with_one_thing_wrong_is_not_connected_to` (Group) |
| 3DES and small groups only with permission, only after better ones were offered \* | `offers`, `wants_less` | `old_ciphers_are_only_for_a_vpn_that_may_use_them` | `a_server_with_one_thing_wrong_is_not_connected_to` (OldIke), `a_server_that_prefers_old_ciphers_gets_new_ones` |
| Nobody on the way can change the offer: the proof covers it | `Fresh::proof` | `it_connects_and_says_what_it_was_given` | `nobody_on_the_way_can_take_the_new_ciphers_out` |
| A public value that gives the key away is refused \* | `Half::agree` in `suite.rs` | `suite`: `both_sides_agree_on_one_key` | `suite`: `a_half_that_gives_the_key_away_is_refused` |
| A nonce has 8 to 256 bytes \* | `nonce` | `it_connects_and_says_what_it_was_given` | `a_server_with_one_thing_wrong_is_not_connected_to` (Nonce, LongNonce, EspNonce) |
| The server proves that it knows the secret \* | `First::take`, `Step::Proof` | the same | `a_server_with_one_thing_wrong_is_not_connected_to` (Proof) |
| The server is who it says | Not checked. Everybody with the secret can choose a name. `status` shows it | `it_says_how_the_server_calls_itself` | |
| Every later message has the right check \* | `Agreement::checked` | `a_server_may_ask_for_new_keys_and_whether_we_are_there` | `what_does_not_prove_to_be_from_the_server_changes_nothing` |
| So has the last word about new keys that the server asked for \* | `confirmed` | `the_last_word_about_new_keys_has_to_be_right` | the same |
| An agreement ends when its time is over: nothing new is made or answered under it \* | `tick` | `an_agreement_ends_when_its_time_is_over` | the same |
| Anybody can ask us to start again, so that counts once in 20 seconds \* | `invited` | `an_invitation_to_start_again_counts_once_in_a_while` | the same |
| Every later message is encrypted | `receive` | the same | the same (Open). Without this line the check above still refuses it |
| Nothing is said about old connections (INITIAL-CONTACT). RFC 2407, 4.6.3.3, has it for the first agreement of a machine with a server, and another program here can have one | `First::take` | `nothing_that_belongs_to_another_program_is_touched` | the same. Real servers: "it goes on while we are connected" |
| Only our own keys and our own agreement are taken back | `Session::close` | the same | the same |
| A message counts once, also one of ours that comes back \* | `Agreement::takes`, `number` | the same | `a_message_counts_once_and_only_from_the_server`, `a_dead_server_does_not_look_alive` |
| The numbers that are remembered have a limit, and are never forgotten under one agreement \* | `MOST_NUMBERS`, `worn` | `numbers_of_messages_run_out_and_start_with_a_new_agreement` | the same |
| Only an answer to an open question says that the server lives \* | `informed` | `a_server_may_ask_for_new_keys_and_whether_we_are_there` | `a_dead_server_does_not_look_alive` |
| Only the address and the ports of the server count \* | `receive` | the same | `a_message_counts_once_and_only_from_the_server` |
| A refusal that nobody proved decides nothing \* | `agree`, `broken` in `client.rs` | `a_server_that_starts_and_knows_nothing_yet_is_not_the_end` | `one_forged_message_ends_nothing`, `a_refusal_that_is_repeated_all_the_time_decides_nothing`, `a_refusal_after_our_proof_is_not_heard` |
| Quick mode is about our protocol and ports \* | `about` | `a_server_may_ask_for_new_keys_and_whether_we_are_there` | `a_server_with_one_thing_wrong_is_not_connected_to` (Port, Protocol, Nothing), `what_does_not_prove_to_be_from_the_server_changes_nothing` |
| ESP in transport mode, as offered, with a number above 255 \* | `chosen` | `it_connects_and_says_what_it_was_given` | `a_server_with_one_thing_wrong_is_not_connected_to` (Mode, Number) |
| 3DES for ESP only with permission, and then only when the server itself says "no proposal chosen", or keeps silent while IKE uses old ciphers already, or asks for new keys with nothing else. It is asked for AES once more when it was only slow \* | `offer_less`, `answered`, `informed`, `asked` | `esp_gets_new_ciphers_whenever_the_server_has_them` | the same, and `a_server_with_one_thing_wrong_is_not_connected_to` (OldEsp) |
| Lengths that lie are refused | `wire.rs` | `wire`: `what_is_written_is_read_again` | `wire`: `a_length_that_lies_is_refused`, `noise_does_no_harm` |

## ESP: RFC 4303

Everything is in `crates/tunnelrow-ipsec/src/esp.rs`.

| Rule | Code | Accepted | Refused |
|---|---|---|---|
| The check comes before decrypting, and takes the same time for every wrong one | `Pair::open`, `same` in `suite.rs` | `esp`: `a_packet_is_taken_once_and_only_whole` | the same. The order and the time are only shown by reading |
| A packet is taken once, within 1024 \* | `Window` | `esp`: `a_late_packet_is_taken_and_a_very_late_one_is_not` | the same |
| A number is never used twice for sending | `Pair::seal` | `esp`: `numbers_never_start_again` | the same |
| New keys come before numbers or time run out | `replace`, `Pair::worn` | `it_stays_up_for_a_day_with_new_keys`, `numbers_at_their_ends_do_no_harm` | For time. No test for numbers that run out over a whole connection |
| Keys end when their time is over, also when there are no new ones \* | `Session::tick` | `keys_end_when_their_time_is_over` | the same |
| New keys come after 1 GB under 3DES, whose blocks are small \* | `Pair::worn` | `esp`: `small_blocks_get_new_keys_after_a_while` | the same |
| Old keys end 30 seconds after new ones \* | `tick`, `OVERLAP` | `old_keys_open_what_was_under_way_and_nothing_later` | the same |
| Each packet has a random start of its own | `Pair::seal` | `esp`: `a_packet_is_taken_once_and_only_whole` | the same |

The bytes of the padding are not looked at. The check covers them.

## NAT traversal: RFC 3947 and 3948

| Rule | Code | Accepted | Refused |
|---|---|---|---|
| The server has to know IPsec in UDP \* | `First::choice` | `it_connects_and_says_what_it_was_given`, `a_server_from_before_the_rfc_works_too` | `a_server_with_one_thing_wrong_is_not_connected_to` (NoUdp) |
| After the first messages everything goes to port 4500 | `First::take`, `shared` | the same. Every test looks at the ports | Real servers: "only IPsec was on the wire" |
| Two clients behind one address do not meet: each needs a port of its own inside, because the server sends answers by address and port. We take any, and the usual one only for a server that takes no other, when no other program here speaks IPsec and none of our own has it there. The service looks again every few seconds | `Attempt::shift`, `not_ours`, `set_alone`, `look_beside` | `a_server_that_takes_only_the_usual_port_gets_it_when_that_is_free`, `another_program_can_come_and_go`, `a_server_that_still_holds_the_usual_port_is_asked_slowly` | `nothing_that_belongs_to_another_program_is_touched`, `old_ciphers_are_the_reason_also_beside_another_program`, `one_at_a_time_has_the_usual_port_of_a_server`, `another_program_that_starts_again_keeps_the_usual_port`. Real servers: "another program with a connection to the same server" |

What the server says about NAT in its own messages is not read, because UDP is used in every case. Checksums inside are not looked at, as RFC 3948 allows, because ESP covers every byte.

## L2TP: RFC 2661 and 3193

| Rule | Code | Accepted | Refused |
|---|---|---|---|
| Nothing of L2TP leaves or arrives without ESP | `Attempt::protect`, `work` in `client.rs` | `it_connects_and_says_what_it_was_given` | Every test looks for the secret and the password in what leaves. Real servers: "only IPsec was on the wire" |
| Inside, only UDP from port 1701 to our port \* | `content` in `client.rs` | the same | `a_server_with_one_thing_wrong_is_not_connected_to` (From, To) |
| Only our tunnel and our call \* | `Tunnel::read` | `tunnel`: `data_comes_in_every_shape` | the same, and `tunnel`: `a_control_message_counts_once_and_in_its_turn` |
| Control messages count once and in their turn \* | `Tunnel::control` | `tunnel`: `a_control_message_counts_once_and_in_its_turn` | the same |
| A tunnel that wants a password of its own is refused | `Tunnel::obey` | | `tunnel`: `a_server_may_refuse_the_tunnel_or_the_call` |
| A goodbye goes through every layer in its order, and is said again when it got lost: PPP, the call, the tunnel, the keys | `Client::leave` | `a_goodbye_goes_through_every_layer_in_its_order` | Real servers: "the server let go of the keys at once", "and of the place within 5 seconds". pppd waits 3 seconds after its yes, as RFC 1661 says, and 6 when it gets no end of PPP |
| A text of the server is short and gives no orders to a terminal | `clean` in `lib.rs` | `a_server_that_ends_it_is_quoted` | `a_reason_names_the_layer_and_obeys_nobody` |
| Floods cost a fixed amount | `client.rs`, `ppp.rs` | `a_server_that_talks_without_end_gets_one_answer_each_time` | `a_server_that_starts_over_without_end_is_left_alone`, `nothing_that_the_server_says_breaks_it` |

## PPP: RFC 1332, 1334, 1661, 1877 and 1994

Without another name it is in `crates/tunnelrow-l2tp/src/ppp.rs`.

| Rule | Code | Accepted | Refused |
|---|---|---|---|
| No packet and no address before the password is right \* | `Ppp::take` | `ppp`: `the_password_goes_out_once_the_link_stands` | `ppp`: `nothing_goes_through_before_the_password_is_right` |
| An answer has to fit the method, and have the number of the last question \* | `plain`, `challenged` | `ppp`: `a_hash_answers_a_challenge` | `ppp`: `an_answer_about_the_password_has_the_number_of_the_question` |
| A refused password is never sent again by itself, also not in another network or after a restart \* | `Fault::lasts`, `Device::begin`, `learn` in `store.rs` | `a_password_that_worked_is_not_forgotten_and_not_repeated` | `a_wrong_password_is_never_tried_again`, `a_refused_password_waits_for_the_user_at_every_start`. Real servers: "it was sent once" |
| A packet has at least 576 bytes and at most what fits | `wishes`, `Client::work`, `Offer::check` | `it_connects_and_says_what_it_was_given` | `ppp`: `what_is_not_known_is_refused_and_what_is_wrong_corrected` |
| At most two DNS servers, and none that cannot be one | `opened` | the same | By reading |
| After ten corrections it is over | `answered`, `wishes` | | `ppp`: `what_is_not_known_is_refused_and_what_is_wrong_corrected` |
| An address that cannot be one is refused | `opened`, `Offer::check` | `it_connects_and_says_what_it_was_given` | `ppp`: `a_silent_or_useless_server_is_given_up` |
| The server gives no networks and no domains | `l2tp.rs` in `tunnelrow-core` | the same | `a_server_cannot_take_what_belongs_to_another_vpn` |
| Lengths that lie are dropped | `options`, `take` | the same | `ppp`: `lengths_that_lie_are_dropped` |

## MS-CHAPv2: RFC 2759

| Rule | Code | Accepted | Refused |
|---|---|---|---|
| The answer is the one of the RFC | `answer` in `password.rs` | `password`: `the_example_of_rfc_2759` | |
| The server proves that it knows the password \* | `proven`, `challenged` | `ppp`: `a_server_that_proved_itself_cannot_ask_for_less` | `ppp`: `a_server_that_does_not_know_the_password_gets_nothing` |
| Without that proof no password goes out, unless the user allows it \* | `wishes` | `a_server_that_proves_nothing_needs_permission` | the same. Real servers: "PAP is refused", "CHAP is refused" |
| Once it did, it cannot ask for less in the same connection \* | `challenged`, `wishes` | `ppp`: `a_server_that_proved_itself_cannot_ask_for_less` | `ppp`: `a_server_that_proved_itself_cannot_ask_for_less_in_the_same_connection` |
| Nor at a later start \* | `Known` in `kind.rs`, `Device::begin`, `learn` in `store.rs` | `what_a_server_proved_counts_at_every_start` | the same. Real servers: "it does not get the password in another network or after a crash" |

Somebody who has the shared secret and poses as the server gets an answer that was made from the password, and can search for the password with it. The README says so.

## What is kept over a restart

Everything is in `state.json`, for root only, and none of it is a secret.

| What | Until | Test |
|---|---|---|
| The server proved the password | The VPN is added again | `what_a_server_proved_and_refused_is_known_until_the_user_says_otherwise` in `store.rs` |
| The password was refused | Another one is given and works, or the VPN is switched off and on | `an_answer_that_works_takes_the_place_of_what_was_refused` in `store.rs`, `a_refusal_overtakes_an_offer_that_waits` in `service/mod.rs` |
| The networks, and the DNS server that was named last | The VPN is added again | `a_server_that_names_no_dns_any_more_changes_nothing`, `what_ended_and_what_was_offered_is_known_after_a_restart` in `store.rs`. Real servers: "a server that names no DNS server any more changes nothing" |

## What is not tested

- Two clients behind one address when one is the VPN of macOS. It is tested with strongSwan and xl2tpd as the other one. A server that allows one connection for each user still ends or refuses one of the two.
- Whether comparing takes the same time. `same` uses `subtle`.
- A connection that lives until the numbers of ESP run out.
- Whether the number in a question of the server only goes up. RFC 3706 advises to look at it, and here each message counts once instead.
