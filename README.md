# DAST - Debian Another Setup Tool

DAST is a system administration tool for Debian, Ubuntu and their derivatives, inspired by openSUSE's YaST. It is one static executable that runs in any terminal: locally, over SSH or on a serial console. It needs no runtime, interpreter or extra library.

**This is an early version.** It covers the daily administration of a computer, its network and firewall, containers, virtual machines, secure access to it, copying files between computers, desktop environments, Cockpit, a security audit, and backups of the configuration. See [what works](#what-works-today) and [what does not yet](#not-implemented-yet).

## What works today

| Area | What you can do |
|---|---|
| Dashboard | See load, memory, disks, updates and services on one screen, with alerts that lead to the right place |
| System Overview | See distribution, hardware, storage, network, ports, services, packages, firewall, containers, virtualization, Cockpit, accounts, desktops and security facts. Reads only. |
| Software & Packages | Search, install, remove, purge, update and repair packages. Manage repositories with their keys, and version rules. |
| Software Patterns | Install groups of software such as Office, Development, Docker or Virtualization. Make, import and export your own. |
| Users & Groups | Create, change, lock and delete users and groups; passwords, expiry, administrator rights, sudo rules for single commands |
| Services | Start, stop, restart, enable and disable services; see dependencies and logs |
| Hardware & Drivers | See every device with its driver, devices that do not work and why; install missing firmware; install the NVIDIA driver of the distribution, with a check at the next start and a way back; prepare a key for Secure Boot |
| Storage Management | See disks, partitions, RAID, LVM, encryption and mounts; read the health of disks and test them; mount at every start; partition and format disks that are not in use; make volume groups and mirrors, replace a failed disk, enlarge filesystems |
| Docker Management | Install Docker and Compose from the distribution; see containers, images, volumes and networks; create, start, stop, limit and remove containers; read and follow their messages; download images; start and update Compose projects; change Docker's settings with a way back; check everything for security problems |
| Virtualization | Install KVM, QEMU and libvirt from the distribution; create virtual machines from a CD, a cloud image, an existing disk or the network, with UEFI, Secure Boot, TPM and cloud-init; start, stop, pause, change, copy and delete them; use their text console inside DAST; make snapshots and backups; manage networks, storage pools and disks; move a machine to another computer over SSH |
| Network Management | See links, addresses, routes, DNS and which program controls them; test the connection; set automatic or fixed addresses, DNS and routes; make VLANs, bridges and bonds; move from Netplan to NetworkManager |
| Wi-Fi Management | Find networks, connect, disconnect and forget them, and switch the radio on or off, through NetworkManager |
| Firewall | See which ports can be reached and by whom; open ports, allow and block addresses, and switch UFW or firewalld on and off |
| Security & SSH: Root Account | See what root can do, lock or unlock its password, deny root over SSH |
| Security & SSH: SSH Server | See who can log in; set rules for root, passwords, keys, attempts, timeouts, users and groups; move the server to another port, with the old one open until a login over the new one has worked |
| Security & SSH: SSH Keys | Generate, import, export and delete keys; choose which keys open your account |
| Security & SSH: Servers | Install your key on another computer, check it, see and remove installed keys |
| Security & SSH: Brute Force Protection | Block addresses that guess passwords for SSH, with rules, exceptions and history |
| SCP - Secure Copy | Copy files and directories to and from one or several servers, checked with SHA-256; continue interrupted transfers; see the history |
| Desktop Environment Manager | Install, choose, start once and remove Budgie, Cinnamon, GNOME, KDE Plasma, LXDE, LXQt, MATE and Xfce, several side by side; switch between GDM, SDDM and LightDM; start the computer with or without graphics; export the selection to another computer |
| Cockpit | Install the web interface for this computer alone or for chosen networks; change its port, the networks that reach it, and when it logs people out; check its certificate; switch it on and off; remove it |
| Security Audit | Look at accounts, sudo, SSH, firewall, open ports, updates, file permissions, Docker, libvirt, Cockpit, backups and more. Findings are sorted by importance and lead to the place where they can be solved. What could not be checked is named. |
| Backup & Restore | Back up single files from `/etc`, see what a restore would change, and restore. Save eighteen areas of the configuration into one file, compare them with the computer, restore them one by one, and carry them encrypted to another computer |
| Logs & Diagnostics | Messages of the whole computer in sixteen categories, from the journal of systemd and from log files: filter by time, level and text, follow, errors since the last start, save to a file. Known forms of passwords, tokens and keys are hidden. Also every change made with DAST |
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
| `--audit` | Print the security audit and exit. Without administrator rights, parts are "not checked" |
| `--audit --json` | The same as JSON |
| `--text` | Numbered menus instead of the full-screen interface |
| `--dry-run` | Show plans without changing anything |
| `--version` | Print the version |

Long lists can be filtered: type `/` and part of a name.

### Good to know

- **Updates cannot be undone.** Repositories rarely keep old versions. DAST says so before each change that has no way back.
- **If an installation fails,** DAST removes the packages it added, but never their configuration or data.
- **A lost connection does not stop a change.** DAST finishes it, checks it and writes the result to the log.
- **Your own account and the last working administrator are protected** from being deleted, locked or stripped of rights.
- **SSH, network and firewall changes return by themselves** after 5 minutes unless you confirm that you can still log in. Network and firewall changes also return if the computer restarts before that.
- **DAST changes the network only through the program in charge:** NetworkManager, Netplan or ifupdown. Links controlled by hand-written systemd-networkd files are shown, not changed.
- **Wi-Fi passwords** are stored only where NetworkManager keeps them. DAST does not show them, and they are not in its logs, backups or on a command line.
- **Before DAST switches a firewall on, it allows SSH.** It refuses rules that would lock out somebody who is logged in over SSH. Rules written by hand are shown, not changed.
- **Ports published by Docker** can be reached whatever UFW or firewalld say. DAST therefore opens them only for this computer unless you choose otherwise, and the plan says for each port who can reach it.
- **Whoever may use Docker is root.** DAST uses Docker through `sudo`, adds nobody to the group `docker`, and shows who is in it.
- **DAST creates no privileged containers** and gives them no system directories or the socket of Docker. A Compose file that asks for such things has to be confirmed by typing the name of the project.
- **Removing a container keeps its volumes.** The plan says what is lost: changes inside the container, its messages, and volumes without a name if you choose so. There is no button that cleans up everything at once.
- **Values of variables are not shown** in plans, logs or lists. Docker itself stores them unencrypted, in files that only root can read.
- **Images are only downloaded when you ask for it.** DAST does not log in to registries and does not build images.
- **Whoever may use libvirt can do nearly everything root can.** DAST uses it through `sudo` and adds nobody to the groups `libvirt` and `kvm`. Ubuntu's package puts every administrator into `libvirt`: DAST takes them out again after the installation, but later updates of that package repeat it. The first screen shows who is in the group.
- **Only machines of the system** (`qemu:///system`) are managed. Machines that belong to single users are named, not changed.
- **Parts of a machine that DAST does not know stay as they are.** If somebody else changes the machine after the plan was shown, DAST stops.
- **Changes to a running machine count from its next start,** unless you choose "now as well" and QEMU can do it. If the two differ, DAST shows both values.
- **Screens of machines listen only on this computer.** DAST shows the SSH command to reach one from elsewhere. Opening a screen for others needs a password, and its picture is not encrypted.
- **Deleting a machine keeps its disks** unless you mark them. A disk that another machine needs cannot be deleted, also if that machine is switched off or only based on it.
- **When the computer shuts down,** libvirt asks the machines to shut down as well and waits up to 5 minutes for them. This can be set in `/etc/default/libvirt-guests`.
- **Snapshots are in the same file as the disk** and do not replace a backup. A snapshot of a running machine includes its memory. Disks in raw format and LVM volumes cannot have any.
- **A backup of a running machine is like its disks after a power failure,** unless the QEMU guest agent runs inside it.
- **A machine that was moved stays here, switched off,** until you delete it. Never start both.
- **A machine with a TPM cannot be moved to an older system,** because the program for TPMs there cannot read what a newer one wrote. DAST checks this before it sends anything.
- **Cloud images are only downloaded from an address that you give,** over HTTPS and with a checksum that you enter.
- **Passwords for SSH can be switched off only after a login with a key has worked.**
- **A second SSH port is proven from outside.** DAST closes the old port only after somebody from another computer has logged in over the new one. The firewall and the brute force protection follow the port.
- **Cockpit listens everywhere when its package is installed alone.** DAST writes its limits before the installation, so that the port is never open to others, not even for a moment. Only networks that you name can reach it.
- **The audit changes nothing.** It finds settings, not break-ins, and "nothing found" is not a promise.
- **Backups of areas leave secrets out** unless you include them: private keys, password hashes, passwords of networks and repositories. The plan names each file that is left out. DAST looks for names and for text that looks like a password or a key. It cannot recognise every secret, so choose a passphrase also for copies of such backups.
- **A backup with secrets leaves the computer only with a passphrase.** Nobody can open it without that, also not DAST. The program `age` opens it too.
- **Restore backups only from people you trust.** DAST refuses files that are damaged or lead to other places, but whoever made a backup decides what the settings in it do.
- **Restoring does not delete anything** unless you choose it, and never changes accounts that exist. Network settings and mounted disks are restored only on the same computer, package sources only on the same version of the system.
- **Backups of areas hold settings,** not home directories, databases, the content of volumes or the disks of machines. They are made when you ask for it, not by a timetable.
- **Brute force protection is a service of its own,** `dast-guard`. It starts only when you switch it on, and needs nftables.
- **Copying needs no `scp` or `sftp` on this computer.** DAST uses SFTP, and the older SCP protocol for servers that have nothing else.
- **Existing files are skipped** unless you choose to replace them. Permissions and dates are kept only if you ask for it.
- **Transfers stop when you leave their screen.** What arrived stays, and **Continue or retry** copies the rest.
- **Desktops are installed small.** Minimal takes only what a working session needs, without recommended packages. It often has no terminal and no browser; **Custom** offers the parts one by one.
- **"Installed" does not mean "works".** Whether a desktop runs on your graphics hardware shows at the first login.
- **NVIDIA drivers come only from the distribution.** After the installation, DAST checks at the next start whether the driver operates the card and the login screen runs. If not, the computer starts in text mode and says why. A driver from another repository is shown and left alone.
- **Secure Boot stays on.** If a driver is built on your computer, its key must be confirmed once on a blue screen at the computer itself, so DAST does not prepare this over SSH.
- **The disk of the running system cannot be partitioned or formatted,** nor any disk in use. There is no way around this. For all others, DAST shows what will be lost and asks for the name of the disk.
- **Mounted disks may be missing.** Unless you choose otherwise, the computer also starts without them.
- **A desktop in use cannot be removed.** Removing one keeps what other desktops need, and never touches files in home directories. NetworkManager stays if a desktop brought it, because it may connect the computer by then.
- **Changing the login manager counts from the next start on,** unless you choose to switch at once, which ends graphical sessions.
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
| `/etc/ssh/sshd_config.d/00-dast-port.conf`, `/etc/systemd/system/ssh.socket.d/00-dast-port.conf` | Ports of the SSH server; the second where systemd opens them |
| `/etc/systemd/system/cockpit.socket.d/90-dast.conf` | Where Cockpit listens, and for whom |
| `/etc/cockpit/cockpit.conf` | Settings of Cockpit. What others wrote there stays. |
| `/etc/dast/guard.json` | Rules of the brute force protection |
| `/etc/netplan`, `/etc/NetworkManager/system-connections`, `/etc/network/interfaces` | Network settings, in the files of the program in charge |
| `/etc/NetworkManager/conf.d/90-dast.conf` | Makes NetworkManager use fixed addresses after a restart, where the system needs it |
| `/etc/ufw`, `/etc/firewalld` | Firewall rules, made with `ufw` and `firewall-cmd` |
| `/etc/fstab` | What is mounted at every start |
| `/etc/mdadm/mdadm.conf` | Names of mirrors |
| `/etc/docker/daemon.json` | Settings of Docker. What others wrote there stays. |
| `/etc/libvirt/qemu` | Machines and networks, written by libvirt |
| `/var/lib/libvirt/images` | The usual storage pool |
| `/var/backups/machines` | Backups of machines, readable only by root |
| `/var/lib/dast/tables` | Partition tables from before each change |
| `/var/lib/dast/driver.json` | The graphics driver that DAST installed, and whether it works |
| `/etc/lightdm/lightdm.conf.d/90-dast.conf`, `/etc/sddm.conf.d/90-dast.conf` | Default desktop |
| `/etc/accountsservice/user-templates` | Default desktop for GDM |
| `/var/lib/dast/desktops.json` | Which packages came with which desktop, for a later removal |
| `/usr/local/lib/dast/dast` | Copy of DAST for the protection service |
| `/var/lib/dast-guard` | Blocked addresses and history |
| `~/.config/dast/servers.json` | Your servers, without passwords |
| `/etc/apt/keyrings` | Keys of repositories you add |
| `/etc/sudoers.d/dast-*` | Sudo rules made with DAST |
| `~/.config/dast/config.json` | Your own settings, which take precedence. Create it by hand. |
| `/var/lib/dast/backups` | Backups, readable only by root. Those of areas are files named `areas-...tar.gz`. |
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
make test-desktops  # installs and starts every desktop in VMs
make test-hardware  # network, Wi-Fi and firewall in VMs
make test-devices   # firmware and graphics drivers in VMs
make test-storage   # disks, LVM and mirrors in VMs
make test-docker    # containers, images and Compose in VMs
make test-virt      # virtual machines inside VMs, and between two VMs
make test-maintenance  # SSH port, Cockpit, messages, audit and backups in VMs
```

The same commit and Go version produce identical files. `make test-vm` needs QEMU with KVM, `genisoimage`, `openssl` and an SSH client. It downloads about 1 GB to `~/.cache/dast-test`. `make test-desktops` needs 8 GB of free memory, downloads several GB more, and takes about an hour. `make test-virt` needs nested virtualization and 6 GB of free memory.

## Documentation

- [Architecture](docs/architecture.md): how DAST is built and how to add an operation
- [Recovery](docs/recovery.md): what to do when something went wrong
- [Testing](docs/testing.md): what is tested, how, and what is not

## Not implemented yet

None of this is in the program, and the menu does not show it.

| Phase | Content |
|---|---|
| 10 | Installation, signed updates, release |

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). The bundled libraries keep their own licenses, found next to their code in `vendor/`.
