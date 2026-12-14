# Testing

## On your own machine

`make check` changes nothing outside temporary directories. It covers:

- every step of the operation engine, including failed and dishonest rollbacks
- backups: damage, file type changes, secrets, attributes
- requests to the helper, with malformed, unknown and oversized input
- detection on file trees for Debian stable, testing and unstable, Ubuntu LTS, Linux Mint, LMDE and MX Linux with sysvinit
- simulations, package names, source files and keys; key fingerprints are compared with GnuPG if it is installed
- software patterns, including damaged and hostile files
- the rules that protect accounts, and a search for the password in everything an account change writes
- services on simulated systemd and sysvinit systems
- rules for the SSH server, including ones that would lock everybody out
- keys in both formats, compared with `ssh-keygen`, and damaged or hostile key files
- servers: a small SSH server inside the test plays unknown, changed and unwilling servers
- file transfers with SFTP and SCP in both directions: connections that break at many points, cancelling, full disks, planted links, targets that appear meanwhile, and servers that send false names, sizes or content
- brute force protection: forged log lines, crafted user names, exceptions, growing block times, lost firewall rules and restarts
- Docker: a small Engine inside the test answers over a socket; hidden ways to system directories, values of variables in plans and errors, damaged settings, ranges in use, Compose files that ask for too much
- virtual machines: definitions with unknown parts, the disk for cloud-init, password scrambling against a published example, ranges of addresses, what stands against a move, downloads from a server inside the test, harmful output on the console, cut at every place, and plans that are made twice while lists change their order and free memory moves
- messages of the computer: every category from written samples, hidden passwords, control characters
- Cockpit: the drop-in is written and read back, foreign and edited files
- the security audit: each finding from written facts, and nothing that cannot be read counts as good
- backups of areas: archives with links, `..`, other paths, devices, wrong sums, sizes and modes, a wrong bit at many places, content that grows without end; links in home directories that appear between the plan and the change; encryption with every kind of cut and change
- desktops on a simulated computer with packages that depend on each other: installation, failure, defaults in all three login managers, a choice for one login, shutdown in between, removal down to the exact list of packages, profiles
- the screens in both interfaces, from menu to finished change

To try DAST by hand without risk, use `dast --dry-run`.

## In virtual machines

`make test-vm` boots Debian 13 and Ubuntu 26.04 cloud images with KVM. Images are checked against the published checksums. Each run works on a throwaway copy that is reachable only from your machine. The transfer tests use both machines at once and copy in both directions.

| Test | Shows that |
|---|---|
| detection | The report is complete as root and changes no files |
| dry run | Nothing is written, as root or as a normal user |
| root | A restored file has its old content, owner, mode and attributes |
| sudo user | A change works with a password typed at the prompt, the log names the user, and no helper stays behind |
| full screen | The terminal is handed to sudo and back |
| no sudo rights, sudo missing | DAST explains the problem and changes nothing |
| failed apply, failed verify | The previous state comes back |
| helper | Bad requests are refused, as is a program file anyone can modify |
| packages | Install, upgrade, remove, purge and cleanup work; a changed configuration file survives; package scripts see the same umask and signals as with plain `apt-get`; essential packages are refused |
| interrupted packages | A failing package is removed again without touching earlier data; a broken installation is noticed and repaired; DAST waits for another package manager and then gives up cleanly |
| repositories | A signed repository works. A wrong or missing key or an unreachable server brings the old files back. An unrelated broken repository does not matter. |
| lost connection | An installation is finished, checked and logged after the SSH connection is cut, as a sudo user and as root |
| patterns | All 16 can be planned with their optional packages. Two are really installed and removed, one of them Docker with its service. |
| desktop packages | The whole catalog of desktops is planned with all parts. Xfce is installed without login screen and removed again. |
| accounts | Real logins work, or are refused after locking and expiry; a sudo rule allows exactly one command; the last administrator is protected; a failed creation leaves nothing behind |
| services | Every action and its undo; a service that fails after its start; a faulty SSH configuration; the warning for SSH; the dashboard alert |
| ssh policies | Each rule is checked with real logins. An unconfirmed change returns, an open session survives, and a rule that another file overrides is undone. Passwords stay on until a key login has worked. |
| root account | After locking, `su`, console and SSH refuse root, while `sudo` and cron work |
| key deployment | DAST's keys, with and without passphrase, open a real OpenSSH server in the same machine. A changed host key stops everything, and other entries stay. |
| brute force | Attacks from separate addresses are blocked, over IPv4 and IPv6, and the blocks expire. They survive flushed rules, a crash and a restart of the computer. The protection works beside ufw, firewalld, iptables and Fail2ban without changing their rules. A logged-in administrator is never blocked, forged messages are ignored, and removal leaves nothing behind. |
| transfer: key deployment | A key is installed on the other machine, and OpenSSH's own client accepts it |
| transfer: basics | 2000 small files, a file of 1 GB, and names with quotes, blanks and special characters arrive unchanged, while `scp` and `sftp` are missing on the machine that runs DAST |
| transfer: existing files, several servers | Files are skipped, replaced, or replaced with the old version kept. The same files go to two servers and come from both; one that is switched off does not stop the other. |
| transfer: lost connection, killed | DAST connects again by itself after a short break. After a long one, or if DAST is killed, the same part file is continued. No incomplete file ever has its normal name. |
| transfer: changed identity | A server that comes back with another key gets nothing |
| transfer: limits | Missing space and missing rights are noticed before the start, and a disk that fills up during the copy leaves nothing behind |
| transfer: only SFTP, only SCP | A server without a shell, and one without SFTP |
| without systemd | On Debian 13 with sysvinit, services can be controlled, and the brute force protection blocks, expires, survives restarts and can be removed |
| serial console | Both interfaces work at a serial login |

### Desktops

`make test-desktops` is separate because it takes about an hour. Its machines have a virtual graphics card. The tests type at the real login screen and take pictures of the running desktops, stored in `build/desktops` to be looked at by a person.

| Test | Shows that |
|---|---|
| each of the eight desktops | A minimal installation, a restart, a login at the login screen and a running session with its main programs. Removal is refused while it runs, and afterwards leaves the same packages as before, except NetworkManager where the desktop brought it. Logins stay fast. |
| choices, with LightDM, SDDM and GDM | Two desktops side by side: the default, the choice of one person and the choice for one login start the right one. All stored choices return after that login, or after a restart without one. Removing one desktop leaves the other working. |
| login managers | Switching between the three at once and at the next start; a broken one brings the old one back; starting without graphics and back |
| text console | Xfce (X11), Plasma (Wayland) and, on Debian, GNOME are started from DAST on a console as a normal user, and the logout leads back to DAST. GNOME 49 and later is refused with the reason |
| broken installation | The added packages are removed and nothing is configured. If updates were part of it, which cannot be undone, DAST says what is missing and the repair completes it. |

Packages are kept in `~/.cache/dast-test`. APT checks them against the signed lists in each machine.

### Network, Wi-Fi and firewall

`make test-hardware` uses machines with three network cards. Wi-Fi is simulated by the kernel, with two real access point programs.

| Test | Shows that |
|---|---|
| links, with Netplan, NetworkManager and ifupdown | Fixed and automatic addresses, routes, VLANs, bridges and bonds arrive in the kernel. Undo brings every file and address back. |
| time limit, hard restart | A change that cuts the SSH connection returns after 5 minutes, or after a restart without warning |
| move | From Netplan to NetworkManager and back, with a failure in the middle and a restart before the confirmation |
| wifi | Scan, wrong password, connection with and without password, radio, stored connections. The password is then searched for on the whole system: logs, journal, temporary files and DAST's records. |
| ufw, firewalld | Switching on over SSH, opening ports, allowing and blocking addresses, each tried from separate addresses over IPv4 and IPv6. Undo, a failure in the middle and a restart before the confirmation bring the old state back. Other rules stay the same. |

### Devices and graphics drivers

`make test-devices` installs the real NVIDIA drivers. No virtual machine has such a card, so a made-up one stands in for it.

| Test | Shows that |
|---|---|
| firmware | The kernel asks for a missing file, DAST names the package, and after its installation the file is found |
| Debian | The driver is built and installed. Because it finds no card, the next start ends in text mode with the reason. With a made-up card that seems to work, the login screen stays. A restart in the middle of the check counts as failure. Removal leaves no package and no setting behind. |
| Ubuntu with Secure Boot | The ready-made signed module is installed, and Secure Boot accepts it |
| Debian with Secure Boot | A module that was built here is rejected. After its key is confirmed on the blue screen, the kernel loads it. |

### Storage

`make test-storage` gives each machine four empty disks.

| Test | Shows that |
|---|---|
| used disks | The disk of the system, swap space and disks with something built on them are refused. Nothing is written if a program holds the disk, if the name is wrong, or if the disk changed after the plan. |
| filesystems | All six are made and the kernel reads a file back. A partition whose filesystem cannot be made disappears again. Deleting and enlarging keep the other data. |
| mounts | A wrong option and a busy directory bring the old `/etc/fstab` back. Mounts return after a restart, and the computer starts with one disk unplugged. |
| volume groups | Volumes over two disks, enlarged while in use, after a restart, and removed |
| mirrors | A failed disk is replaced. One disk is unplugged, the computer starts with the other, and a new one is filled. The data stays the same. |
| health | An NVMe disk made by QEMU, and a disk that says nothing |
| special cases | A new partition takes the largest gap, not the first. Pools, volumes with snapshots and volumes that are switched off are refused. A mirror with an unplugged disk can be deleted. |

### Docker

`make test-docker` needs no public registry. The images are made of the distribution's BusyBox, and a registry in the same machine hands them out. Every effect is checked with the kernel, `curl` or files, not with DAST.

| Test | Shows that |
|---|---|
| installation | Docker and Compose are installed and answer. Addresses of a libvirt network that is switched off are left out. |
| settings | Settings of others stay. If Docker does not start, or does not know a setting, the old file returns and Docker runs. |
| images | Downloading, a missing image, a name that moves to a newer image, removing names, used and nameless images |
| containers | Ports for this computer and for everybody, tried from another address over IPv4 and IPv6; limits in the kernel; every action; refused directories, also through links, `..`, second mounts and volumes; data stays after the container is removed |
| secrets | The value of a variable is searched for on the whole system, also after a failed start. Only Docker and containerd keep it, in files that other users cannot read. |
| messages | Filters, and following through `sudo` until Ctrl-C or a lost connection. No helper stays behind. |
| failures | Containers that cannot start, end at once, keep ending or need a taken port leave nothing behind |
| storage | Volumes and networks in use are refused; conflicts with links, routes, other networks and libvirt; a closed network has no way out |
| daemon | The same containers run after a restart, also after five in a row; with live-restore they keep their processes; stopped means stopped |
| compose | Start, update, stop and removal with the data kept; a file that changes after the plan; a taken port; a project that opens the computer |
| firewall | Published ports pass UFW. On Debian's Docker 26 a neighbour can also reach a container whose port is only for this computer, and DAST says so. |
| audit | Each planted fault is found, and a careful container gives no finding |
| restart, removal | Containers return with the computer. Docker is removed and installed again, and the data is still there. |

"Failed verify" uses the small program in `tests/vm/faultop`, because no real operation fails that step on demand. It uses the same engine but is not part of DAST.

The check for changed files skips places the system writes to by itself, such as the journal, package caches and the time service.

### Virtual machines

`make test-virt` starts machines inside of the virtual machines, so this computer must allow nested virtualization. Most of them run the kernel of the distribution with a BusyBox that answers on the serial console: what DAST did is compared with `virsh dumpxml` and with what the system inside sees.

| Test | Shows that |
|---|---|
| installation | KVM, QEMU and libvirt are installed and answer; nobody joins a group; looking does not start a stopped service |
| networks | Closed networks and NAT, fixed addresses, names, bridges with VLAN tags; addresses that are in use are refused |
| pools | Directories, filesystems and LVM; disks are made, enlarged, copied in and deleted; those in use are refused |
| creation | Each option of the wizard arrives: processors, memory, disks, UEFI, Secure Boot, TPM, networks, start order. A cloud image starts with the chosen user, and the password is stored only scrambled |
| failed creation | If QEMU or LVM fails in the middle, no file, machine or network card is left |
| actions, changes | Every action; changes now and for the next start; unknown parts stay; a change by somebody else stops DAST |
| disks, network cards | Adding and removing while the machine runs; a move to a full disk leaves everything as it was |
| firmware | From BIOS to UEFI, Secure Boot and back, with and without TPM |
| screens and passwords | A screen cannot be reached from another address until it is opened. The password is searched for on the whole system |
| snapshots | With and without memory; a file inside shows that the old state is back |
| deletion | Disks that others need stay, also if they are linked, based on, or open in another program |
| creation: cloud image | With the guest agent, a backup freezes the filesystems. They go on afterwards, also if the answer of the freeze is lost or the first try to end it fails |
| copies, backups | Copies have their own identity; a backup of a running machine is restored; a changed byte is found |
| download | Wrong checksums, unencrypted detours and images that point to other files leave nothing behind |
| person | Wizard, console and deletion through both interfaces, with a password for sudo. Harmful output does not reach the terminal |
| with Docker | Containers and machines reach the outside side by side, also after a restart; neither takes the addresses of the other |
| move | From Debian to Ubuntu and back, through the screens: a missing network, a fault at the very end, content, UEFI settings and TPM. A TPM that the older system cannot read is refused before anything is sent. If the answer is lost after libvirt there has taken the machine, it is removed again. |

### Cockpit and maintenance

`make test-maintenance` uses one machine each with Debian 13 and Ubuntu 26.04. Other computers are played by network namespaces with their own addresses, and for the restore by a second machine.

| Test | Shows that |
|---|---|
| messages, following | Every category shows its messages, filters work, planted passwords and control characters do not appear, following ends with Ctrl-C |
| ssh port | Both ports answer, with UFW and firewalld, and a network that was closed stays closed. Sessions survive. Without a login from outside, or with one from this computer, the old port cannot be closed. An unconfirmed change returns |
| ssh port after a restart, ssh socket, in the screens | The old port is back after a restart without confirmation; `ssh.socket` and `ssh.service` both work |
| cockpit | During the whole installation the port is never open to others. Only chosen networks reach it. After the removal only its own settings are left |
| cockpit and a firewall, cockpit without dast | Rules come and go with the networks; a Cockpit that somebody else installed is recognised, and open ones are reported |
| audit | Every finding is caused and found; an ordinary user is told what was not checked |
| audit of a computer in order | No false alarm |
| backups of areas | Planted secrets are in no backup made without them, in no log and in no plan. `tar` unpacks the file. A full disk and a killed run leave nothing behind |
| restoring areas | Thirteen areas are changed and come back with content, owner and mode. Files that SSH or sudo refuse return at once; a port that nobody confirms returns by itself. A link that a user puts in the way reaches nothing |
| restoring people | Accounts, groups and passwords return; a failure halfway leaves no trace |
| restoring machines and projects | Definitions of libvirt and files of Compose; a killed restore; a full disk |
| carrying a backup away | `age` opens what DAST encrypted, and the other way round. Copies on a USB stick (FAT), a full one, cut files, links and pipes |
| restoring on another computer | From Debian to Ubuntu or back: accounts, SSH with its keys, settings of users. What does not fit is refused |
| without systemd | Messages, audit, SSH port and restoring on Debian 13 with sysvinit |

## Not tested

- **Real Wi-Fi adapters:** only simulated ones were used. Company logins (802.1X) can be used if NetworkManager has them stored, but that was not tried.
- **Real switches:** VLANs and bonds were made and looked at in the kernel, not connected to other devices.
- **Docker from Docker's own repository (`docker-ce`), as a snap or without root, and Podman:** recognised by their packages and files in tests on a simulated computer only.
- **Docker with firewalld, or on several computers (Swarm):** not tried. Swarm is shown and not managed.
- **Public registries:** all downloads came from a registry in the same machine, without encryption. Docker Hub and its limits were not tried.
- **Images that need a login, building images, backups of volumes:** not offered.
- **Remote interface of Docker with certificates:** the security check reads only the options for it.
- **Security check for old images, images without a digest and containers that ran out of memory:** tried only with written examples.
- **Compose with graphics cards, `extends` and `include`:** Compose resolves them; DAST's judgement was tried only with written examples.
- **Real NVIDIA cards:** the drivers were installed and loaded, but never operated a card. DAST cannot notice a login screen that runs while the monitor stays black.
- **AMD and Intel graphics:** only shown and completed with packages, not seen running.
- **Printers, Bluetooth, sound and the like:** DAST shows them and their drivers and does not set them up.
- **Failing disks:** simulated by marking them as failed or unplugging them. The judgement of their health was tried with written examples and the disks of QEMU.
- **Not offered for storage:** making filesystems or partitions smaller, moving partitions, RAID other than mirrors, pools and snapshots of LVM, Btrfs on several devices, ZFS, and setting up encryption.
- **ARM64:** the program is built but has never been run.
- **Linux Mint, LMDE, MX Linux, Debian testing and unstable:** only with file trees written by hand, not on running systems.
- **Pop!_OS, elementary OS, Zorin OS, Kali Linux:** not at all.
- **Without systemd:** only services, the brute force protection, the SSH port, messages, the audit and backups were tried on a running system, Debian 13 changed to sysvinit. MX Linux itself was not.
- **Attacks from very many addresses:** blocking single addresses only slows them down.
- **File transfers to other servers:** only OpenSSH on Debian and Ubuntu was tried. BusyBox, network storage devices and Windows were not.
- **Logins with one-time codes:** not supported.
- **Most software patterns:** 14 of 16 are planned by APT but not installed. On other distributions, some packages may be missing; DAST then shows that.
- **Steam:** offered only if 32-bit packages are enabled, which the test machines do not have.
- **Distribution upgrades:** DAST does not offer them.
- **Desktops on real graphics cards:** only a virtual one was used, without 3D acceleration.
- **Desktops with all optional parts, and the Standard selection:** planned by APT, not started.
- **Pantheon:** Debian and Ubuntu do not offer it, so it was never installed.
- **LXDM, XDM, WDM, SLiM and greetd:** recognised and can be made the default, but not tried on a running system. DAST cannot set their default desktop.
- **Desktops without systemd:** not tried.
- **Cockpit in a browser:** its login page and its answer to a login were read with `curl`. Its pages were not used.
- **Restoring networks:** only small changes to the files of cloud images, and never on another computer, because DAST refuses that. Settings of NetworkManager and firewalld were not restored in a machine.
- **Restoring login screens and desktops:** the files were compared, without a desktop that uses them.
- **The audit on a computer that was really attacked:** it looks at settings only.
- **Windows as a guest:** the wizard chooses settings for it, but it was never installed.
- **libvirt with one service for each part:** recognised in tests on a simulated computer only. Debian and Ubuntu use a single service.
- **Installers of distributions:** machines were started from a small test CD and from a cloud image, not through a whole installation.
- **SPICE:** set up only where QEMU has it, which needs a package of its own. The test machines do not have that.
- **Large memory pages and many processors:** DAST's settings were checked, not their effect in a guest.
- **Not offered for virtual machines:** handing over graphics cards and other devices, moving a running machine, snapshots of a running machine without its memory, Xen, LXC, clusters, drivers for Windows, and networks with IPv6.
