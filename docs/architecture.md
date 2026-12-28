# Architecture

## Context

tunnelrow talks to:

- VPN servers, over UDP;
- the network of the machine: one interface, routes, a firewall and the DNS setting, through the tools of the system;
- the user, by a command line;
- a public DNS server, only when somebody asks for the exit address of a VPN.

It connects to nothing else.

## Components

| Component | Responsible for | May depend on |
|---|---|---|
| `crates/tunnelrow-core` | Every decision about traffic. No files, sockets or clock | `boringtun` |
| `packet`, `pieces`, `flows` | Reading and rewriting packets, and who may answer | Nothing |
| `import`, `profile`, `text` | Files of strangers | Nothing |
| `settings`, `plan` | Rules, and the table that is made of them | `profile` |
| `adapter`, `wireguard` | What the router needs of a VPN, and the first kind | `boringtun` |
| `kind` | What a kind with a protocol of its own has to do, and what it can ask | `profile` |
| `l2tp` | L2TP over IPsec as an adapter | `tunnelrow-l2tp` |
| `engine` | The router between the interface and all VPNs | All of the above |
| `crates/tunnelrow-ipsec` | IKE and ESP for one server. No sockets and no clock. For every kind that uses IPsec | RustCrypto |
| `crates/tunnelrow-l2tp` | L2TP and PPP inside it, and connecting again | `tunnelrow-ipsec` |
| `crates/tunnelrow-system` | The interface, routes, firewall, DNS, sockets around our own routes, and the journal | The core |
| `crates/tunnelrow-client` | Finding files, and talking to the service | The core |
| `crates/tunnelrow` | The command line and the service in one program | All of the above |
| `crates/tunnelrow-lab` | A small internet for the tests. Never in a package | The core |

`tunnelrow-system` holds the only code of the program that is not safe Rust, in `device.rs`. The lab has some of its own in `card.rs`.

## Concurrency

The service is one loop that owns everything. What waits has a thread and tells the loop through one bounded channel: one for the interface, one for each socket, one for each request, one for changes of the network, one for signals. Nothing is shared and nothing is locked. When the loop is behind, packets wait in the queues of the system and are dropped there, as on any network.

## Data

In a directory that only root can open: `/var/lib/tunnelrow` on Linux, `/Library/Application Support/tunnelrow` on macOS. Files are replaced in one step.

| File | Holds |
|---|---|
| `state.json` | VPNs without keys, rules, chains, and what is switched on. It has a version |
| `keys.json` | Private and shared keys, for root only |
| `changes.json` | The journal: what was changed in the system and how to take it back |

The socket is `/run/tunnelrow/control` or `/var/run/tunnelrow/control`. One line of JSON is a request, one line is the answer. The types are in `control.rs`.

## Flows

**A packet out.** A program sends it to our interface. The table names the longest network that holds the address, and with it the VPN. The source becomes the address that this VPN gave out, the checksums are corrected, and the flow is remembered. The adapter encrypts it. The result is a datagram for a server: over a socket that goes around our routes, or, in a chain, as a packet inside the VPN before it.

**A packet in.** The adapter decrypts and checks it. A datagram for a VPN inside this one goes to that VPN. Anything else has to be the answer to a flow that went out through the same VPN, or it is dropped.

**Switching on.** The state is written, the table is made, then in this order: journal, firewall, interface, routes, DNS. If one fails, everything goes back to what it was. The traffic is held from the first moment, also while the VPN still connects.

**A crash.** The interface goes away with the process, and its routes with it. The firewall stays. The system starts the service again, which first takes back what the journal names, except the firewall, and then switches on what was on.

**Another network.** The system says that something changed. The service compares what the network looks like, and when the way out is another one it opens new sockets and agrees on new keys. The table is made again with the networks that the machine is in now.

## Adding a kind of VPN

1. Add its settings to `Kind` in `profile.rs`, with a check for what a hostile file can say, and its servers to `Kind::servers`. Secrets are texts under a `Purpose` and never part of the profile.
2. Read its files in a module of its own next to `import.rs`. What is not known is left out and named, a script is never run.
3. Write a `Driver` from `kind.rs`. `start` returns at once with something that is `Running`, and dropping that stops everything. Name it in `speaker` in `drivers.rs` of the service.
4. Take every connection to a server from `Outside`, or hand a socket of a library to `adopt`. Anything else ends in our own routes, or at the firewall.
5. Say everything through `Teller`: `Offer` once connected and after each change, `Packet` for what comes out, `Lost` while the server is silent. Packets are whole, with their IP header.
6. Ask with `Ask` and wait for `answer`. Say `Refused` when the server does not take a text, and never send the same one again: an account can be locked by that.
7. Say `Ended` when only the user can go on. The service keeps the traffic stopped as its guard says, and never starts it again by itself.
8. Treat everything of a server as hostile. The service checks each offer, but lengths and texts of the protocol are for the driver.
9. Leave routes, the DNS and the firewall alone, also when a library wants to set them.
10. `made_up.rs` in the lab is the smallest one, and `made_up.rs` in its tests shows how to test one without a network.

A protocol that is only datagrams to servers, such as WireGuard, is an `Adapter` and not a driver: the router speaks it itself, it needs no thread or socket, and it also runs through another VPN. It says the same news with `Action::Tell`, gets answers in `answer`, and says goodbye in `close`.

## Which network wins

From the strongest: rules, the networks that a VPN names itself, the private networks that the machine is in, the choice for everything else. Between networks of one kind the longest counts.

A private network that the machine is in does not win from the same network of a VPN: somebody who runs an access point could otherwise hand out 10.9.0.0/16 and see what was meant for a company. A public network is never believed to be local for the same reason.

## Threats

| Asset | Entry point | Trust boundary | Threat | Defence |
|---|---|---|---|---|
| The machine | A file of a VPN service | Stranger to user | Scripts, hidden text, huge or broken values | Nothing is run. Limits on size and number. Types that refuse what cannot be right, checked again in the service |
| The machine | The socket of the service | User to root | Orders from another user, floods | The owner only, asked of the system. 16 connections, and 8 more for root, 8 MB per line, a time limit. Typed requests, no command, no path |
| Traffic | The network | Outside to inside | A hostile access point names local networks, routes or DNS servers | The firewall follows our table and not the routes. Public networks are never local |
| Traffic | A drop, a crash, a stop or an update | Inside to outside | Packets leave in the open | The firewall, see above. Whatever is not known counts as "stopped" |
| Traffic | Another program, or a rule of the owner | Beside the service | The firewall is flushed or passed by | It is looked at every few seconds and put back. A VPN is refused when a rule before ours lets traffic pass |
| Traffic | A server that sends on to other servers | Server to machine | Holes in the firewall for any address | Two public addresses besides those of the profile, never for the DNS, and only for the user that speaks the protocol |
| The machine | A VPN server | Server to machine | Connections to services here, answers that nobody asked for, broken packets | Only answers to known flows, of the VPN that was asked. Every length is checked. Limits on flows and pieces |
| Keys | Files, logs, messages | Root to user | Reading them | One file for root. The types hide themselves. Values of keys are never in a message |
| Passwords | A server that only pretends | Server to machine | Asking for the password in the open | Only inside IPsec, after both sides proved the shared secret. With MS-CHAPv2 the server proves the password too, and once it did it cannot ask for less until the VPN is switched off. Without it `status` says so. A wrong password is never sent again by itself |
| Traffic | An L2TP server, or somebody on the way to it | Network to machine | Making it use old ciphers | Never without `--old-ciphers`. With it they are offered only after the server refused the others or did not answer to them. Nobody on the way can take the others out of an offer, because the proof of the secret covers it. Somebody who blocks or refuses the first offer in the name of the server can still make it send the second, which then depends on what the server prefers. `status` says when they are used |
| Traffic | An L2TP server | Server to machine | Taking the traffic or the questions of another VPN, or letting its own out | Networks and domains come only from the user. The address and the DNS server count only inside this VPN. A server that names no DNS server any more does not change where questions go |
| The program | Its own file | User to root | Replacing what root runs | `service install` copies it to a place that only root can write |

Out of scope: somebody who is root already, a VPN service that looks at its own traffic, and hiding that a VPN is used.

Limits that are known:

- When the machine starts there is no guard until the service runs. On Linux the system waits for the service before the network comes up. macOS knows no such order.
- Between the moment that another program flushes the firewall and the next look at it, up to four seconds, only routes hold the traffic. A program that is bound to a network card gets past those.
- Programs that answer connections from the internet, such as an SSH server, answer through the VPN when everything goes through one.
- Another VPN program next to a VPN for everything has its own server blocked by the guard.

## Constraints

Linux with nftables and iproute2, kernel 5.6 or newer. macOS 13 or newer. Windows comes later, see the [roadmap](roadmap.md).

| Budget | Target | Measured by |
|---|---|---|
| Speed through one VPN | 500 Mbit/s on one core | By hand until there is a benchmark |
| Speed through a chain of two | 300 Mbit/s | By hand until there is a benchmark |
| Memory of the service with ten VPNs on | 50 MB, flat over 30 minutes | By hand until there is a benchmark |
| Processor of the service with one VPN on and no traffic | 1 percent of a core | By hand until there is a benchmark |
