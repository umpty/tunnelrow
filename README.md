<img src=".github/logo.svg" width="72" height="72" alt="">

# tunnelrow

Runs several VPNs at the same time, each for its own part of the traffic, also one through another.

Not released yet.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- tunnelrow
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name tunnelrow
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/tunnelrow` and `brew upgrade`.

## Usage

```sh
tunnelrow
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
