# Brief

| Field | Value |
|---|---|
| Size | product |
| Blueprint | [desktop-app.md](https://github.com/umpty/handbook/blob/main/blueprints/desktop-app.md) |
| Stack | rust, with web for the interface |
| Owner | ssl |

## Problem

Somebody with a paid VPN, one for work and one to a server at home has three programs for it. Each wants to be the only one: they change the same routes and the same DNS, hand out the same addresses, and only one can be on. When one drops, traffic goes out in the open, or the network is gone until the machine starts again.

## Users

People who get files from a VPN service, an employer or their own server, and want them on at the same time, each for its own part of the traffic. They know what a network such as 10.9.0.0/16 is, or got it from somebody who does.

## Prior art

openconnect and strongSwan ran in a container, against servers of our own. The others were judged from their manuals.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| wg-quick | Read | Small, on every system, one file is enough | Two files with the same address or the same network collide. A drop is not noticed. Runs the scripts in a file as root. Its guard against leaks is a line that everybody copies | The meaning of the file |
| openconnect 9.12 | Used | Speaks seven protocols and can hand packets to another program without touching routes or DNS | One VPN per program, no rules between them | That door, for later kinds |
| strongSwan 6.0 | Used | Keeps IKEv2 apart from routes and addresses when asked | Made for servers, hard to set up | The same |
| WireGuard for macOS | Read | Clear, native | No rules between VPNs, only through the store of Apple | One switch for each VPN |
| Tunnelblick | Read | Careful about what was there before | OpenVPN only | Putting everything back |
| Amnezia, TunnlTo, Pritunl Client | Read | Rules for applications or sites in some | Each for its own service, protocol or system | Rules in words |

## What makes this one worth using

1. **Several at once, also with the same address.** Every VPN hangs on one router of our own, so the system never sees that two of them hand out 10.2.0.2.
2. **One through another, without routes.** A chain is a datagram inside a VPN. The network of the machine only sees the first server.
3. **What belongs in a VPN does not leave in another way.** Routes and firewall come from the same table. The tests watch the wire while a server disappears and while the service is killed.
4. **The network comes back.** Everything that is changed is written down first, and taken back after a crash, by the service or by one command.

## Stack

See [decisions/0002](decisions/0002-one-router.md) and [decisions/0003](decisions/0003-kinds-are-adapters.md).

## Scope

In [roadmap.md](roadmap.md).

## Non goals

- A VPN service, an account, or a list of servers.
- A server. Others connect to nothing here.
- Ciphers or protocols of our own.
- Getting around the check of a company that wants a managed machine. When a server asks for that, tunnelrow says so and stops.

## The worst faults

| Fault | Rule | Test |
|---|---|---|
| Traffic leaves in the open when a VPN drops | The router keeps it, and the firewall forbids it | "the server is gone" in `live/linux` and `live/macos`, which count the packets on the wire |
| The same when the service crashes | The firewall stays without the service, and is replaced in one step | "the service is killed" |
| IPv6 or the DNS goes around a VPN | A VPN for everything takes both families. Port 53 only opens for us | `a_vpn_carries_what_it_names`, "IPv6 does not go around a VPN without it", "the old DNS server cannot be asked around it" |
| The network is broken after a crash | A journal before each change | "the network is as before after a repair without the service" |
| A file runs a program | Scripts are shown and never run | `a_script_is_shown_and_left_out`, "no script ran" |
| Another user gives orders to root | The socket belongs to one user, and the service asks the system who is there | `live/linux`, "another user is refused" |
| A server reaches into the machine | Only answers come in, and only from the VPN that was asked | `a_server_cannot_reach_into_the_machine` |
| A key in a log, a message or an ordinary file | One file for root only, and types that do not print | `a_key_never_shows`, "no key is in the log" |
| A chain that loops | A VPN hangs on one that is there already, so a circle cannot be made | `everything_named_has_to_exist` |

## Updates

By the next package or the same install command, see the README. The state has a version, and one from a newer program is left alone.

## Budgets

In [architecture.md](architecture.md#constraints).

## Entry points

In [architecture.md](architecture.md#threats).

## Deviations

- Packages are signed ad hoc or not at all, as the blueprint says for the time before there is an identity.
- `ci.yml` and `release.yml` belong to the project, because it has two stacks and live tests.

## Done

- Everything under the worst faults is tested on the wire on Linux and macOS, and fails when the rule is taken out.
- Two files of different services that hand out the same address work at the same time, and one through the other.
- A person used it for a week in place of the programs of the services, with sleep, other networks and a restart in between.
- The budgets hold.
