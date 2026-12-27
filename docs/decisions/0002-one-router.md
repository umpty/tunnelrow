# 2. One interface and a router of our own

Status: accepted

## Context

The usual way gives each VPN an interface and lets the routes of the system choose. Two VPNs that hand out the same address, which many services do, cannot both have it on one machine without network namespaces, and macOS and Windows have none. One VPN through another needs routes to servers that depend on other routes. Each system does all of this in its own way.

macOS only gives the Network Extension to programs of paying members. A root service may open an interface of its own without any entitlement.

## Decision

The service has one interface with one address of its own. Packets are matched with the table in our own code, get the address of the chosen VPN, and are given to its adapter. A VPN in a chain hands its datagrams to the VPN before it instead of to a socket.

This was tried first in containers against the WireGuard of the Linux kernel, with two servers that both hand out 10.2.0.2: both work at the same time, one works through the other, and the wire shows only the first server.

## Consequences

- The same code decides on every system. Only the interface, routes, firewall and DNS differ.
- Shared addresses, chains and loops are no special cases.
- Every packet passes through our process, which is slower than the kernel. The budget in the architecture says how much is enough.
- There is one size for packets: the smallest of all VPNs that are on. Larger ones are answered with an error that names the size.
