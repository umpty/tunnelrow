# 5. We build and ship openconnect as a program of its own

Status: accepted

## Context

[Decision 3](0003-kinds-are-adapters.md) left openconnect to the user or the system. macOS does not have it, so everybody would need a package manager first, and each would have another version. The handbook does not allow software under the LGPL inside a project under MIT.

The command of openconnect is made for a terminal. Its state is text that changes between versions, a code can only be given on the command line, where every user of the machine sees it, it sends a password again when a line breaks, and its connections cannot be led around our own routes.

## Decision

`tunnelrow-openconnect` is a separate program of our own around `libopenconnect`. It is built from unchanged archives with a known SHA-256, and tunnelrow talks to it over two sockets. tunnelrow itself links none of it and works without it.

- It runs as a user of its own in a cage, because it reads what strangers send with code in C. It has no files: `open` in the program is ours too, and gives the library a client certificate from memory. That way the cage needs no view of its own on files, no network of its own and no right to make them.
- It has no network of its own. The service opens each connection, only to the server of the profile, and hands it over. `socket` and `connect` in the program are ours and take the place of those of the system for the library.
- We judge the certificate ourselves, on macOS with the system. libopenconnect would also take one that is only meant for clients.
- The packages hold its licenses, and each release holds its complete source with the script that builds it, in the same place. That is what the LGPL asks for in section 6. Whoever wants another libopenconnect builds the program again and puts it in place.
- OpenSSL is inside, without anything that is loaded later. libxml2 and zlib are those of macOS there, and inside on Linux.
- It uses functions of the library that are not public, for the browser, for the reason of a refusal and for sending nothing twice. That only works because the version is fixed.

This differs from the rule of the handbook on purpose, and only for this program.

## Consequences

- We answer for updates of four projects. `openconnect/README.md` says how.
- The connection is TLS over TCP. DTLS is off: on macOS openconnect has [an open problem](https://gitlab.com/openconnect/openconnect/-/issues/637) with it.
- Other SSL VPNs that openconnect knows are close, but each needs its own tests first.
