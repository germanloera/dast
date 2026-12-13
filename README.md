# DAST - Debian Another Setup Tool

DAST is a system administration tool for Debian, Ubuntu and their derivatives, inspired by openSUSE's YaST. It is one static executable that runs in any terminal: locally, over SSH or on a serial console. It needs no runtime, interpreter or extra library.

**This is an early version.** It covers the daily administration of a computer, secure access to it and copying files between computers. See [what works](#what-works-today) and [what does not yet](#not-implemented-yet).

## What works today

| Area | What you can do |
|---|---|
| Dashboard | See load, memory, disks, updates and services on one screen, with alerts that lead to the right place |
| System Overview | See distribution, hardware, storage, network, ports, services, packages, firewall, containers, virtualization, Cockpit, accounts, desktops and security facts. Reads only. |
| Software & Packages | Search, install, remove, purge, update and repair packages. Manage repositories with their keys, and version rules. |
| Software Patterns | Install groups of software such as Office, Development, Docker or Virtualization. Make, import and export your own. |
| Users & Groups | Create, change, lock and delete users and groups; passwords, expiry, administrator rights, sudo rules for single commands |
| Services | Start, stop, restart, enable and disable services; see dependencies and logs |
| Security & SSH: Root Account | See what root can do, lock or unlock its password, deny root over SSH |
| Security & SSH: SSH Server | See who can log in; set rules for root, passwords, keys, attempts, timeouts, users and groups |
| Security & SSH: SSH Keys | Generate, import, export and delete keys; choose which keys open your account |
| Security & SSH: Servers | Install your key on another computer, check it, see and remove installed keys |
| Security & SSH: Brute Force Protection | Block addresses that guess passwords for SSH, with rules, exceptions and history |
| SCP - Secure Copy | Copy files and directories to and from one or several servers, checked with SHA-256; continue interrupted transfers; see the history |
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

Long lists can be filtered: type `/` and part of a name.

### Good to know

- **Updates cannot be undone.** Repositories rarely keep old versions. DAST says so before each change that has no way back.
- **If an installation fails,** DAST removes the packages it added, but never their configuration or data.
- **A lost connection does not stop a change.** DAST finishes it, checks it and writes the result to the log.
- **Your own account and the last working administrator are protected** from being deleted, locked or stripped of rights.
- **SSH changes return by themselves** after 5 minutes unless you confirm that you can still log in.
- **Passwords for SSH can be switched off only after a login with a key has worked.**
- **Brute force protection is a service of its own,** `dast-guard`. It starts only when you switch it on, and needs nftables.
- **Copying needs no `scp` or `sftp` on this computer.** DAST uses SFTP, and the older SCP protocol for servers that have nothing else.
- **Existing files are skipped** unless you choose to replace them. Permissions and dates are kept only if you ask for it.
- **Transfers stop when you leave their screen.** What arrived stays, and **Continue or retry** copies the rest.
- **DAST does not refresh package lists by itself.** The dashboard shows how old they are.
- **Backups made before account changes contain password hashes.** Only root can read them.

DAST switches to numbered menus by itself if the terminal cannot show the full-screen interface. Set `NO_COLOR=1` to turn colors off.

### Requirements

- Linux on x86-64 or ARM64
- Debian, Ubuntu or a derivative. Elsewhere the overview works, but DAST reports the system as unsupported.
- `sudo` for changes as a normal user, or a root login

Other system tools (`apt-get`, `dpkg`, `useradd`, `visudo`, `systemctl`, `journalctl`, `nft` and others) are used if present. If one is missing, the affected entry says so.

### Files

| Path | Content |
|---|---|
| `/etc/dast/config.json` | Settings for all users |
| `/etc/dast/patterns` | Your own software patterns |
| `/etc/ssh/sshd_config.d/00-dast.conf` | Rules for the SSH server |
| `/etc/dast/guard.json` | Rules of the brute force protection |
| `/usr/local/lib/dast/dast` | Copy of DAST for the protection service |
| `/var/lib/dast-guard` | Blocked addresses and history |
| `~/.config/dast/servers.json` | Your servers, without passwords |
| `/etc/apt/keyrings` | Keys of repositories you add |
| `/etc/sudoers.d/dast-*` | Sudo rules made with DAST |
| `~/.config/dast/config.json` | Your own settings, which take precedence. Create it by hand. |
| `/var/lib/dast/backups` | Backups, readable only by root |
| `/var/log/dast/dast.log` | Every change made with administrator rights |
| `~/.local/state/dast/dast.log` | Your own sessions |
| `~/.local/state/dast/transfers` | History of your transfers: names, sizes and checksums |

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
| 5 | Desktop environments and display managers, with their software pattern |
| 6 | Network, Wi-Fi, firewall rules, SSH port, hardware drivers, storage |
| 7 | Docker |
| 8 | KVM, QEMU and libvirt |
| 9 | Cockpit, security audit, wider backups, system logs |
| 10 | Installation, signed updates, release |

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). The bundled libraries keep their own licenses, found next to their code in `vendor/`.
