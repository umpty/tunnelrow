# Architecture

## Context

tunnelrow talks to:

- VPN servers, over UDP or TCP;
- the network of the machine: one interface, routes, a firewall and the DNS setting, through the tools of the system;
- the user, by a window, a menu in the bar and a command line;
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
| `apart` | What the service and the process of an adapter say to each other | `adapter`, `kind` |
| `crates/tunnelrow-openvpn` | OpenVPN from the side of the client, and its files. No files, sockets or threads | The core, `rustls`, `ring` |
| `crates/tunnelrow-ipsec` | IKE and ESP for one server. No sockets and no clock. For every kind that uses IPsec | RustCrypto |
| `crates/tunnelrow-l2tp` | L2TP and PPP inside it, and connecting again | `tunnelrow-ipsec` |
| `crates/tunnelrow-system` | The interface, routes, firewall, DNS, sockets around our own routes, and the journal | The core |
| `crates/tunnelrow-openconnect` | The driver for the SSL VPN of a FortiGate: starts the program below, and passes on what it asks | The core, `tunnelrow-system` |
| `openconnect` | That program, in C around `libopenconnect`. It runs in the cage without files and connections of its own, and is not part of the others, see [decision 5](decisions/0005-we-build-openconnect.md) | `libopenconnect` |
| `crates/tunnelrow-client` | Finding files, and talking to the service | The core |
| `crates/tunnelrow` | The command line and the service in one program | All of the above |
| `crates/tunnelrow-app` | The window and the menu in the bar. It never needs root | `tunnelrow-client`, the core |
| `ui` | What the window shows. It reaches one command of the app and nothing else | Nothing |
| `crates/tunnelrow-lab` | A small internet for the tests. Never in a package | The core |

`tunnelrow-system` holds the only code of the program that is not safe Rust, in `device.rs`, `cage.rs` and `socket.rs`. The lab has some of its own in `card.rs`.

## Concurrency

The service is one loop that owns everything. What waits has a thread and tells the loop through one bounded channel: one for the interface, one for each socket, one for each request, one for changes of the network, one for signals. Nothing is shared and nothing is locked. When the loop is behind, packets wait in the queues of the system and are dropped there, as on any network.

Protocols other than WireGuard run in a process of their own for each VPN: `tunnelrow service speak`, with one socket to the service and nothing else. The service sends it datagrams and packets and gets the same back. When the process dies the VPN ends, and its traffic stays stopped.

What that process says is as hostile as the server that it listens to:

- An address to send to has to be a server of the profile, an offer is checked, and a packet has to fit a known flow.
- What waits has a limit in bytes in every direction: 1 MB from the process, 4 MB to it, 4 MB to a server over TCP. Above it packets are dropped, or the process waits.
- What makes the service look at the whole, such as an offer, may come 32 times at once and then twice a second. Taking offers gets a tenth of the time.
- An error of ours in what one VPN said ends that VPN, and not the service.
- A later offer cannot take away what an earlier one held. `agree.rs` keeps it and asks the user, and it decides which names a VPN may answer next to one that carries everything.

The process is in a cage from `cage.rs` before it gets a secret or a byte of the server. It says `Ready`, and then the service sends the rest.

| | Linux | macOS |
|---|---|---|
| User | One of 64 numbers from 1952000000 on, for one process at a time. In each container it is another 64 | The same |
| Network | No call that opens a socket | Sandbox |
| Files, other programs | No call that opens or starts one | Sandbox: only libraries of the system, and only itself |
| Memory | 256 MB by the system, and no memory that can be shared | 512 MB, looked at twenty times a second |
| Threads | 8 by the system | 8, looked at just as often by a thread that goes before all others |
| Processor | After everything else | The same |
| Its end | With the service, and everything of its user | The next service, `repair` or `uninstall` ends what is left |

A VPN that is switched off can say goodbye for another 1.5 seconds, for a server that has to answer first. It keeps its process and its sockets that long, talks only to its own servers, and carries nothing.

The system counts the threads of a user over everything that runs on one kernel. Two services on it, such as one on the machine and one in a container, take the same numbers and can stop each other's processes.

The cage is only for readers of our own. A program of others needs more, such as files, and has no cage yet.

## Data

In a directory that only root can open: `/var/lib/tunnelrow` on Linux, `/Library/Application Support/tunnelrow` on macOS. Files are replaced in one step.

| File | Holds |
|---|---|
| `state.json` | VPNs without keys, rules, chains, and what is switched on. It has a version |
| `keys.json` | Private and shared keys, for root only |
| `changes.json` | The journal: what was changed in the system and how to take it back. A second one is next to the socket |

The socket is `/run/tunnelrow/control` or `/var/run/tunnelrow/control`. One line of JSON is a request, one line is the answer. The types are in `control.rs`.

## Flows

**A packet out.** A program sends it to our interface. The table names the longest network that holds the address, and with it the VPN. The source becomes the address that this VPN gave out, the checksums are corrected, and the flow is remembered. The adapter encrypts it. The result is a datagram for a server: over a socket that goes around our routes, or, in a chain, as a packet inside the VPN before it.

**A packet in.** The adapter decrypts and checks it. A datagram for a VPN inside this one goes to that VPN. Anything else has to be the answer to a flow that went out through the same VPN, or it is dropped.

**Switching on.** The state is written, the table is made, then in this order: firewall, journal, interface, routes, DNS. The firewall is first because it is found again without the journal, and because a full disk must not keep it away. If one fails, everything goes back to what it was. The traffic is held from the first moment, also while the VPN still connects.

**A crash.** The interface goes away with the process, and its routes with it. The firewall stays. The system starts the service again, which first takes back what it finds, except the firewall, and then switches on what was on.

**Putting it back.** `off`, `service repair` and `service uninstall` do not trust the journal: it can be lost while the system stays changed. Everything of ours can be told from the rest in the system itself, and is looked for there again at the end.

| | How it is known as ours |
|---|---|
| Firewall | The table `inet tunnelrow`, or the anchor `com.apple/tunnelrow` |
| Rules for routing on Linux | Priority 5280 or 5290 with exactly our words |
| Routes that stay without the interface | On Linux in table 5290, on macOS the flags 1 and 2 |
| `/etc/resolv.conf` | Our head line or our DNS address, anywhere in it. The earlier text is in it as remarks, and in the journal |

**What is known.** `state.json` exists from the first start. When it is gone while the journal, the firewall or a key says that there was something, that counts as damaged.

**Another network.** The system says that something changed. The service compares what the network looks like, and when the way out is another one it opens new sockets and agrees on new keys. The table is made again with the networks that the machine is in now.

## Adding a kind of VPN

1. Add its settings to `Kind` in `profile.rs`, with a check for what a hostile file can say, and its servers to `Kind::servers`. Secrets are texts under a `Purpose` and never part of the profile.
2. Read its files in a module of its own next to `import.rs`. What is not known is left out and named, a script is never run.
3. Write a `Driver` from `kind.rs`. `start` returns at once with something that is `Running`, and dropping that stops everything. Name it in `speaker` in `drivers.rs` of the service.
4. Take every connection to a server from `Outside`. Anything else ends in our own routes, or at the firewall.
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
| The name of a server | A file that names it so | Inside to outside | The network sees which VPN is used | Known and said. Only the service may ask, for that name, while that VPN connects: by user 0 with the mark on Linux, because the mark alone can be set by small tools of every user, and by root with the group 5290 on macOS |
| Traffic | Another VPN, whose server says what it does not carry | Server to machine | It opens a hole for what the first one carries | What one leaves out goes to the next one that carries it |
| Traffic | Another program, or a rule of the owner | Beside the service | The firewall is flushed or passed by | It is looked at every few seconds and put back. A VPN is refused when a rule before ours lets traffic pass. When that rule comes later, it is said, and the routes still lead into the VPN |
| Traffic | A server that sends on to other servers | Server to machine | Holes in the firewall for any address | Two public addresses besides those of the profile, never for the DNS, and only for the service |
| The machine, other VPNs | A process that a server took over | Process to root | Memory, numbers and orders without end, looking into another process | The cage and the limits above. `live/hostile` runs such a process |
| The machine | A VPN server | Server to machine | Connections to services here, answers that nobody asked for, broken packets | Only answers to known flows, of the VPN that was asked. Every length is checked. Limits on flows and pieces |
| Keys | Files, logs, messages | Root to user | Reading them | One file for root. The types hide themselves. Values of keys are never in a message |
| Passwords | A server that only pretends | Server to machine | Asking for the password in the open | Only inside IPsec, after both sides proved the shared secret. The server has to prove with MS-CHAPv2 that it knows the password too, unless the user allows less with `--plain-password`. Once it did, it has to do that at every start: the service keeps this with the profile until the VPN is added again. Not covered: whoever has the shared secret and poses as the server can search for a weak password with the answer that it gets. A refused password is marked in the store, and not sent again until the user answers or switches the VPN on again |
| Traffic | An L2TP server, or somebody on the way to it | Network to machine | Making it use old ciphers | Never without `--old-ciphers`. With it they are offered only after the server refused the others or did not answer to them. For ESP a refusal has to come from the server itself, and silence only counts when the first agreement is old already. Nobody on the way can take the others out of an offer, because the proof of the secret covers it. Somebody who blocks or refuses the first offer in the name of the server can still make it send the second, which then depends on what the server prefers. `status` says when they are used |
| Traffic | An L2TP server | Server to machine | Taking the traffic or the questions of another VPN, or letting its own out | Networks and domains come only from the user. The address and the DNS server count only inside this VPN. A server that names no DNS server any more does not change where questions go, also not after a restart of the service |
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
