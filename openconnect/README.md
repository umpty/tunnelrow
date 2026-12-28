# tunnelrow-openconnect

A small program that speaks the SSL VPN of a FortiGate with [libopenconnect](https://www.infradead.org/openconnect/). tunnelrow starts it as a user without rights and talks to it over two sockets, on which it also hands over each connection to the server. It opens none itself, and changes no address, route or DNS setting.

## Build

```sh
openconnect/build target/openconnect
```

It needs a C compiler, `make`, `perl` and `curl`, and on Linux the headers of the kernel. On macOS that is what Xcode brings. The sources are downloaded once, and each has to have the SHA-256 in `sources`. The archives of a release are in `openconnect-source-<version>.tar`: put them in `target/openconnect/archives` to build without a network.

## License

`tunnelrow-openconnect.c` is under [MIT](../LICENSE), like tunnelrow. libopenconnect is under the LGPL, version 2.1. To use a changed one, unpack it, change it, put its new archive and SHA-256 in `sources`, and build. The new program takes the place of the installed one:

```sh
sudo install -m 755 target/openconnect/arm64/tunnelrow-openconnect /Library/PrivilegedHelperTools/tunnelrow-openconnect   # macOS
sudo install -m 755 target/openconnect/x86_64/tunnelrow-openconnect /usr/local/libexec/tunnelrow-openconnect              # Linux
```

The next `tunnelrow on` uses it. `tunnelrow service install` puts the one of the package back.

On Linux musl is inside too, under MIT. Its text is in `musl-COPYRIGHT` and in `NOTICES-openconnect`.

## Its cage

Once it runs it can open no file and no connection, and start nothing. On Linux it takes a list of allowed calls from the service and puts it on before it reads anything of a server, on macOS a sandbox is around it from the start. So a call that a new version of a library needs may be refused. `cage.rs` in `crates/tunnelrow-system` has the list. `HOSTILE=1 openconnect/build target/openconnect` also makes one that tries to get out, and one that does not put on its part of the cage.

## Packages

`openconnect/pack <target> <directory>` puts the program and `NOTICES-openconnect` into a package. The release attaches `openconnect-source-<version>.tar` next to the packages: the unchanged archives, our source and the script, which is everything that is needed to build the same program or a changed one.

## Update

1. Download the new archive and its signature, and check it with the key that the download page of openconnect names. OpenSSL and libxml2 publish a SHA-256.
2. Put address and SHA-256 in `sources`.
3. `make fortigate`.

Look for new versions of all four once a month, and at once when one of them reports a security problem.
