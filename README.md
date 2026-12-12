# DAST - Debian Another Setup Tool

DAST is a system administration tool for Debian, Ubuntu and their derivatives, inspired by openSUSE's YaST. It is one static executable that runs in any terminal: locally, over SSH or on a serial console. It needs no runtime, interpreter or extra library.

**This is an early version.** It contains the core that later modules build on. See [what works](#what-works-today) and [what does not yet](#not-implemented-yet).

## What works today

| Area | What you can do |
|---|---|
| System Overview | See distribution, hardware, storage, network, ports, services, packages, firewall, containers, virtualization, Cockpit, accounts, desktops and security facts. Reads only. |
| Backup & Restore | Back up files from `/etc`, see what a restore would change, and restore |
| DAST Logs | Read and filter what DAST recorded |
| Settings | Change DAST's own settings for all users |

## Use

Copy the file for your processor to the machine and run it:

```sh
chmod +x dast-linux-amd64
./dast-linux-amd64
```

Start it as a normal user. DAST asks for your password through `sudo` only when a single action needs administrator rights.

| Option | Effect |
|---|---|
| `--report` | Print the system report and exit |
| `--report --json` | The same as JSON |
| `--text` | Numbered menus instead of the full-screen interface |
| `--dry-run` | Show plans without changing anything |
| `--version` | Print the version |

DAST switches to numbered menus by itself if the terminal cannot show the full-screen interface. Set `NO_COLOR=1` to turn colors off.

### Requirements

- Linux on x86-64 or ARM64
- Debian, Ubuntu or a derivative. Elsewhere the overview works, but DAST reports the system as unsupported.
- `sudo` for changes as a normal user, or a root login

Other system tools (`systemctl`, `loginctl`, `getent`, `nft`, `iptables`) are used if present. If one is missing, the affected entry says so.

### Files

| Path | Content |
|---|---|
| `/etc/dast/config.json` | Settings for all users |
| `~/.config/dast/config.json` | Your own settings, which take precedence. Create it by hand. |
| `/var/lib/dast/backups` | Backups, readable only by root |
| `/var/log/dast/dast.log` | Every change made with administrator rights |
| `~/.local/state/dast/dast.log` | Your own sessions |

Apart from that log, which is created the first time DAST runs with administrator rights, nothing is written to system directories until you confirm a change. `--dry-run` does not write the log either.

## Build

You need `git`, `make` and the Go version named in `go.mod`. All Go dependencies are in `vendor/`.

```sh
make            # build/dast for this machine
make release    # amd64 and arm64, with SHA256SUMS
make verify     # check the files against SHA256SUMS
make check      # formatting, vet, tests, race detector
make test-vm    # tests that change systems, in disposable VMs
```

The same commit and Go version produce identical files. `make test-vm` needs QEMU with KVM, `genisoimage`, `openssl` and an SSH client. It downloads about 1 GB to `~/.cache/dast-test`.

## Documentation

- [Architecture](docs/architecture.md): how DAST is built and how to add an operation
- [Recovery](docs/recovery.md): what to do when something went wrong
- [Testing](docs/testing.md): what is tested, how, and what is not

## Not implemented yet

None of this is in the program, and the menu does not show it.

| Phase | Content |
|---|---|
| 2 | Dashboard, APT and repositories, software patterns, users, services |
| 3 | Root and SSH policies, SSH keys, brute force protection, firewall integration |
| 4 | SFTP and SCP transfers |
| 5 | Desktop environments and display managers |
| 6 | Network, Wi-Fi, firewall rules, hardware drivers, storage |
| 7 | Docker |
| 8 | KVM, QEMU and libvirt |
| 9 | Cockpit, security audit, wider backups, system logs |
| 10 | Installation, signed updates, release |

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). The bundled libraries keep their own licenses, found next to their code in `vendor/`.
