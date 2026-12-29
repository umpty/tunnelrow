<img src=".github/logo.svg" width="72" height="72" alt="">

# tunnelrow

Runs several VPNs at the same time, each for its own part of the traffic, also one through another.

**Not ready for use.** It is not released. See the [roadmap](docs/roadmap.md). Today it runs WireGuard and OpenVPN files and L2TP over IPsec on Linux and macOS, from a window, a menu in the bar and the command line.

Two gaps in the protection against leaks are known, both only for a moment:

- When a Mac starts, macOS does not promise that tunnelrow comes before the network. A program that sends at once can be faster.
- When Linux shuts down and `nftables.service` is on, that service takes all rules away. A program that still runs can send a few packets.

## Install and update

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- tunnelrow
sudo tunnelrow service install
```

The same two commands update it. With Homebrew: `brew install umpty/tap/tunnelrow` and `brew upgrade`, then the second line again.

The second line copies the program to a place that only root can write, and lets the system run it. It serves the user who typed `sudo`, and nobody else. Linux needs systemd, `ip` and `nft`.

`sudo tunnelrow service uninstall` stops it, puts the network back and removes it. Your VPNs stay, unless you add `--forget`.

With a window: take the `.dmg`, `.deb` or `.AppImage` of the [last release](https://github.com/umpty/tunnelrow/releases). The window installs the service when you ask for it. The package for macOS is not signed with a certificate of Apple, so macOS asks once in System Settings, Privacy & Security.

## Usage

Drop or paste a file in the window. On the left are your chains, your VPNs by service, and the rules. Each VPN shows the path from this computer to the internet, what it carries, and what happens when it drops. Adding a VPN to the path makes a chain.

On the command line:

```sh
tunnelrow import ~/Downloads/nl-1.conf
tunnelrow on nl-1
tunnelrow status
tunnelrow off nl-1
```

`import` takes `.conf` and `.ovpn` files, a folder or a zip with them, and `-` for standard input. Nothing in a file is ever run: scripts such as `PostUp` are shown and left out.

| Command | |
|---|---|
| `import <file> --name home --group work` | Adds VPNs. `--replace` takes the place of one with the same name |
| `on <name>`, `off <name>`, `off --all` | Several can be on. They are on again after a restart |
| `status` | Every VPN and what it does |
| `exit <name>` | From which address the VPN lets traffic out. This asks a public DNS server |
| `remove <name>` | Removes a VPN and its keys |

`--json` writes one document. Exit codes: 0 done, 1 not done, 2 wrong usage, 3 switched on and not connected yet.

### OpenVPN

A file for OpenVPN works with servers of 2.4 and newer, over UDP and TCP. Keys and certificates can be in the file, or next to it in files with an ending such as `.crt`, `.key` or `.pem`. Name, password, a code and the passphrase of a key are asked when they are needed, and kept only when you say so.

What the file itself puts in the VPN, such as `redirect-gateway`, is held from the first moment. Often only the server says it. Then nothing can be held back before the very first connection, and `status` says so.

What was held stays held. When a server comes back and carries less, or no longer names a DNS server or a domain, tunnelrow goes on as before and asks you first. It also asks before a server may look up names of its own next to another VPN that carries everything. All names under an ending that belongs to everybody, such as `com` or `co.uk`, are never given to it.

A file can name several servers, also in `<connection>` blocks and with UDP and TCP mixed. When one of them cannot be trusted or does not answer, the next one gets its turn.

A setting that this program does not know is named and left out. When it matters for safety, the file is refused: `tap`, a static key, compression that is not known, or a check of the server that cannot be done. Ciphers are AES in GCM or CBC and ChaCha20. TLS is 1.2 or newer, and certificates need RSA with 2048 bits or a curve, and SHA-256. [What is checked, and by which test](docs/openvpn-conformance.md) is in a table.

Next to another VPN that carries everything, networks and domains that the server names wait until you agree once: `tunnelrow status` says so, and `tunnelrow answer` shows them. Until then the other VPN carries them. What the file itself names is taken without a question. After an update from a version without this question it comes once for a VPN that you had already.

What an OpenVPN server says is read by a process of its own for each VPN. It runs as a user that owns nothing, without a network, files or the right to start anything, so a mistake in it does not reach your other VPNs or your machine.

### L2TP over IPsec

The kind that many routers offer, with a shared secret, a user name and a password:

```sh
tunnelrow add l2tp office --server vpn.example.com --user eva --network 10.20.0.0/16
tunnelrow on office
```

It asks for the secret and the password when it is switched on. `--network` can be given several times, `0.0.0.0/0` is everything, and `--domain office.example` sends the names of that domain to the DNS server of the VPN. Rules, chains and the protection below work as for every VPN.

A server that only knows 3DES or keys of 1024 bits is refused. `--old-ciphers` allows them for one VPN, and `status` calls it weak while they are used. The server has to support IPsec in UDP (NAT traversal), as nearly all do. Certificates and IPv6 inside the VPN are not supported.

A password that the server refuses is never sent again by itself, also not in another network or after a restart. Some servers allow one connection for each user and refuse the right password while they still hold the last one, for example after a crash. tunnelrow says so when the password worked before. Then switch it off, and on again after a minute.

Everybody who has the shared secret can pretend to be the server. So the server has to prove that it knows the password too, with MS-CHAPv2, and once it did it has to do that every time. A server that only takes the password as it is, or does not ask for one, is refused. `--plain-password` allows that for one VPN: then everybody who has the shared secret can ask for the password and gets it. Adding a VPN again with `--replace` forgets what its server proved.

MS-CHAPv2 does not hide everything. Somebody who has the shared secret and pretends to be the server gets an answer that was made from the password, and can try passwords on it for as long as they like. Take a long random password, and a shared secret that is not public.

A connection of another program to the same server, such as the VPN of the system, is left alone. But many servers allow one connection for each user, and then one of the two is ended or refused. The service looks every few seconds whether another program uses IPsec, also while a VPN is on, and `status` says so.

Some servers only take the usual port of L2TP inside. Two programs cannot have that at the same time towards one server, so a VPN does not take it beside another program. Then `status` says why it does not connect, and it goes on by itself some seconds after the other program has stopped. When the other program comes later, the VPN keeps its connection, and `status` warns that one of the two can stop. The same goes for two of your own VPNs to one such server.

`status` shows how the server calls itself. That is not checked, because everybody with the secret can choose it.

### Rules

Without rules each VPN carries the networks that its file names. When two name the same one, the VPN that was switched on first keeps it. Rules come before that, and the first one that fits counts:

```sh
tunnelrow rule add 10.9.0.0/16 --to work
tunnelrow rule add 192.0.2.7 198.51.100.0/24 --to direct
tunnelrow rule add 203.0.113.9 --to block
tunnelrow rest nl-1
tunnelrow which 10.9.4.1
```

| Command | |
|---|---|
| `rule add <networks> --to <vpn>` | Also `--to direct` and `--to block`. `--at 1` puts it first |
| `rule list`, `rule move 3 1`, `rule remove 2` | Rules are known by their place |
| `rest <vpn>` | Everything without a rule. Also `direct`, `block`, or `own` for what the files say |
| `which <address>` | Where an address goes, and why |

A network that two VPNs carry is held as long as one of them holds it, also when the other one is set to `never`.

Two VPNs may hand out the same address. When both use the same networks inside, only one of them can have a network: the rules say which.

### One VPN through another

```sh
tunnelrow chain add quiet nl-1 se-2
tunnelrow on quiet
```

Traffic goes to the server of `nl-1` first and leaves at that of `se-2`. The network that you are on sees only the first server, and the second server sees only the first. A chain has up to four VPNs, also of different services, and can be used in rules like a VPN.

A VPN can be in several chains when it has the same VPN before it in each of them. Each step leaves less room in a packet: with IPv6 inside, four steps may not fit, and tunnelrow says so.

### The SSL VPN of a FortiGate

```sh
tunnelrow add fortigate work --server vpn.example.com --user eva
tunnelrow on work
```

`on` asks for what it needs: whether an unknown certificate is right, the password, a code. From a script, `tunnelrow answer work` takes one answer from standard input. An unknown certificate is shown with its SHA-256 before anything is sent, and one that changed is asked about again. On macOS the system judges it, with the authorities that you or your company added. On Linux the list of the system does, and a server that forgets to send a certificate in between is asked about too. A certificate that the system vouches for is taken without a question, also in place of one that you trusted. A password and a code are sent once. When the server refuses the password it asks again, and only a wrong password is no longer kept. A password that went out and got no answer is never sent again by itself, also not after `off` and `on` or a new start of the machine: it is asked for. After a refused password the reason is shown. After a refused code only another code is asked for: when the server wants the password before that, the one that it took goes out by itself once more, and after a second refused code it is asked for too. When the session of the server runs out, only `tunnelrow on work` starts again.

| Option of `add fortigate` | |
|---|---|
| `--server vpn.example.com:10443` | The port is 443 without it |
| `--realm staff` | |
| `--certificate me.pem --key me.key` | A client certificate. The key may have a passphrase |
| `--browser` | Sign in with the browser (SAML), in place of `--user`. When a server offers both, this is your choice. The server has to send it back to port 8020, as it does when nobody changed that |
| `--domain corp.example` | Names that are asked inside, for a server that hands out DNS servers and does not say for what |

It works with rules, next to other VPNs and behind one, like a VPN from a file.

- It was tested against a server of our own that speaks this protocol, and not against a real FortiGate yet.
- FortiOS 7.6.3 and newer have no such VPN any more, only IPsec.
- A server that wants FortiClient to check the machine first is not possible. tunnelrow says so and does not claim to have passed a check.
- The connection is TLS over TCP. DTLS, which is faster on a bad line, is not there yet.
- Behind another VPN it is not signed out when it is switched off, because that would show its server. Nor is it when the service is killed. The server ends such a session by itself after a while.
- Next to a VPN that carries everything, the networks and domains that its server names are only taken once you agree. `tunnelrow status` says that it asks.
- What belongs in the VPN is known once the server has said it. Before the first connection nothing is held back.
- Whether a certificate was revoked is not asked on Linux. On macOS that is up to the system.
- A connection that breaks before the password is tried again for some minutes. One that breaks right after it ends the VPN, because the password is not sent twice.
- On a Mac [the domain of your company can be seen](#when-a-vpn-drops), as with every kind of VPN.
- On Linux it needs a kernel from 5.9 on, which can say that the program is in its cage.
- On Linux, names of single domains are only asked inside where systemd-resolved runs.

A program of its own, `tunnelrow-openconnect`, speaks the protocol. It runs as a user of its own that may do nothing but talk to the service, belongs next to `tunnelrow`, and is there in every package. `service install` puts it at `/Library/PrivilegedHelperTools/tunnelrow-openconnect` on macOS and at `/usr/local/libexec/tunnelrow-openconnect` on Linux. You can put another build of it there. See [openconnect/README.md](openconnect/README.md), and [what is checked, and by which test](docs/fortigate-conformance.md).

### When a VPN drops

What belongs in a VPN that is on does not leave in another way. That holds when its server disappears, when the service crashes, stops or is updated, for IPv6 and for the DNS, with one exception on a Mac: see the domain of your company below. The traffic waits until the VPN is back, or until you switch it off. Your own local network stays reachable. On Linux and macOS a test captures the packets on the wire for each of these.

The system starts the service again after a crash. When it cannot read its own files, or they are gone, it does not know what may leave: everything stays stopped, and `tunnelrow status` says why.

Only `off`, `service open`, `service repair` and `service uninstall` take the protection away. The service looks every few seconds whether another program did, puts it back and says so. It cannot do that while it does not run itself.

On macOS the protection is part of the packet filter that is built in. If you have rules of your own there that let traffic pass before it, or that replace the usual ones, a VPN is refused and your rules stay as they are. Switching a VPN on ends connections that the packet filter remembers.

`tunnelrow guard <vpn> <choice>` changes this for one VPN, and `--guard` for one rule or for the rest:

| | The VPN is on and drops | It is switched off |
|---|---|---|
| `while-on`, the usual one | Stopped | As if it were not there |
| `always` | Stopped | Stopped |
| `never` | Directly | As if it were not there |

If the service does not come back, what belongs in a VPN stays stopped. The window and the menu say so and have a button that opens the internet again. On the command line:

```sh
sudo tunnelrow service open
```

That stops the service and switches every VPN off. `service repair` only puts the network as it was and leaves the VPNs on for later: the service stays stopped until the machine starts again or you run `service install`. Both look at the system itself, so they also work when files of tunnelrow are lost, and fail and name what is left if anything is.

**The name of a VPN server can be seen** by the network that you are on. When a file names its server by a name and not by an address, somebody has to say what the address is before there is a VPN. The service asks the DNS server of your network for that one name, only while that VPN connects. No other program can use that way out.

**On a Mac, the domain of your company can be seen** by whoever answers questions for names on the network that you are on. When a VPN of any kind names a domain such as `corp.example`, macOS itself now and then asks there for services under it, for example `_aaplcache._tcp.corp.example`. It does that past every VPN. The names of machines are not in it, and neither is anything that you open. The reason is that the domain also completes short names: `intranet` becomes `intranet.corp.example`. What helps is a VPN without a domain: leave `--domain` or the line out where you can, and write names in full. A choice for each VPN is [planned](https://github.com/umpty/tunnelrow/issues/27).

**When the machine starts**, there is no protection until the service runs. On Linux the system waits for it before it brings up the network, when that is done by a program that keeps to `network-pre.target`, as NetworkManager and systemd-networkd do. On macOS nothing guarantees that order, so programs that start early may send something in the open.

### Next to other programs

A VPN for everything also stops the connection of another VPN program to its own server. Leave one of the two off.

When Linux checks senders strictly (`rp_filter` is 1), the router of your network stays out of every VPN, or it would lose your machine. A machine at work with the same address as your router can then not be reached. `which` and `status` say so.

### Keys

Keys are in one file that only root can read. They are never shown again, also not in a log or a message.

## Development

`make check` runs what CI runs. See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/architecture.md](docs/architecture.md).

## License

[MIT](LICENSE). `tunnelrow-openconnect` contains [openconnect](https://www.infradead.org/openconnect/) under the LGPL 2.1 and OpenSSL under the Apache License 2.0. Its licenses are in `NOTICES-openconnect`, and its complete source is attached to each release.
