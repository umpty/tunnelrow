# 4. IPsec without the kernel, in our own service

Status: accepted

## Context

L2TP over IPsec and IKEv2 are what routers offer and what people set up in the settings of their system. They have to follow the same rules, chains and guard as WireGuard, on macOS with System Integrity Protection and on Linux.

Three ways were looked at:

| Way | Found |
|---|---|
| IKE, ESP, L2TP and PPP in our service, over UDP 4500 | Connected in a virtual Mac with macOS 27.3 and System Integrity Protection on, through the installed service. Rules, chains in both directions and the guard worked without a line for this kind |
| strongSwan with xl2tpd | GPL, two services and pppd. Its library for ESP outside the kernel only does tunnel mode, and L2TP uses transport mode, so the packets go through the kernel and around our router |
| The VPN of macOS | A service can be made as root without a dialog or an entitlement. Starting it from a program found no password in the keychain. It has its own interface and routes, sends its packets around our router, and cannot run through another VPN. Linux has nothing like it |

## Decision

The first way. `tunnelrow-ipsec` holds IKE and ESP, `tunnelrow-l2tp` holds L2TP and PPP. Both only take and give bytes, and are told the time. IPsec always travels in UDP: we say that there is a NAT, also when there is none.

Ciphers, hashes and arithmetic with large numbers come from RustCrypto, whose crates `boringtun` uses already. The protocols are written here. Libraries for them were read:

| Library | Why not |
|---|---|
| pktkit | Does all of L2TP over IPsec, under MIT. One person, seven months old, on ciphers that the same person wrote. No IKEv2 |
| ipsec-ike | IKEv2 from the author of a good client. Published the day before this was decided, needs OpenSSL and an async runtime, and its IKEv1 only speaks to one brand |
| ryke, jkipsec | Early, or only the side of the server |

## Consequences

- A server that cannot do IPsec in UDP does not work. That is rare: every client behind a router at home needs it.
- We answer for the protocol code. It is tested against strongSwan and Libreswan with xl2tpd and pppd, with a NAT on both sides, and with noise.
- Other kinds that use IPsec take the same crate.
- 3DES and groups of 1024 and 1536 bits are only offered for a VPN that was told to, and the status says when they are used.
