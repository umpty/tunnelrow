# 3. Every kind of VPN is an adapter

Status: accepted, except that openconnect is shipped, see [decision 5](0005-we-build-openconnect.md)

## Context

WireGuard is the first kind and not the last: OpenVPN, SSL VPNs and IPsec have to work with the same rules, chains and guard.

## Decision

An adapter takes packets and gives packets. It says which addresses, networks, DNS servers and domains it was given, how much it adds to a packet, and how it is doing. It never touches a route, the DNS or the firewall.

Two shapes fit in this:

- A protocol inside our process that only makes datagrams, as WireGuard does here with `boringtun`, in the version that defguard maintains.
- Another program that hands over packets through a socket and does nothing else. openconnect does this with `--script-tun`, also without root. It was tried against a server of our own that speaks the SSL VPN protocol of FortiGate: the packets, the address, the networks and the DNS server came over, and the addresses, routes and DNS of the machine stayed as they were. strongSwan does IKEv2 with its library for IPsec outside the kernel, and `install_routes` and `install_virtual_ip` off.

Such a program opens its own connection to its server. In a chain it gets an address on this machine that leads into the VPN before it.

## Consequences

- openconnect is LGPL and strongSwan is GPL. They stay separate programs that the user or the system installs. We neither link nor ship them.
- An adapter that is another program brings its own faults. It runs without root where it can.
