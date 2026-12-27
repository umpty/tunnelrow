# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- Rust through [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`
- make
- `make setup` installs the remaining tools

## Live tests

The parts that talk to the system need root and a network of their own, so `make check` does not run them.

`sudo live/linux target/release/tunnelrow` makes namespaces with a router, two WireGuard servers of the kernel and a web server, and watches the wire of a client. It needs `wireguard-tools`, `nftables`, `tcpdump`, `jq`, `curl` and Python. Run it in a container or on a worker, CI does so for each change. A container needs `NET_ADMIN`, `SYS_ADMIN`, `/dev/net/tun` and a `/proc/sys` that can be written. It does not run next to systemd-resolved.

`sudo live/kinds target/debug/tunnelrow` tests the service with a kind of VPN that has a driver. Build that program with `--features made-up`.

`sudo live/systemd target/release/tunnelrow` installs the service on the machine itself, and tests it with systemd and systemd-resolved. Only for a worker.

`live/macos target/release/tunnelrow target/release/internet` does the same on a Mac, with a fake network card and the small internet of `crates/tunnelrow-lab` behind it. It replaces the default route, so it is only for a virtual Mac. CI does not run it.

`live/window-macos <dmg> <internet> <out>` and `live/window-linux <deb> <out>` install a package and use the window and the menu as a person does. They take over the screen, so they are only for a virtual machine or a worker.

The interface is in `ui/`. `make -C ui check` runs its checks. The tests put a stand-in for the service behind it.

## Deviations

- `project.mk` names files in `UNCOVERED`. They talk to the system or to the service, and the live tests use them. The lab is part of the tests.
- `ci.yml`, `release.yml` and `dependabot.yml` belong to the project, because of the live tests, the packages and the interface.
