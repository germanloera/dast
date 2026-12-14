# Architecture

## Packages

| Package | Responsibility |
|---|---|
| `cmd/dast` | Command line |
| `internal/bootstrap` | Choose the interface, open logs, start the helper or the screens |
| `internal/app` | Menus and screens. Changes to the system go through operations; keys, servers, exports and transfers use only the rights of the user. |
| `internal/ui` | Screen model, with the renderers `ui/tui` and `ui/text` |
| `internal/detection` | Read-only probes |
| `internal/compatibility` | What the distribution supports and through which component |
| `internal/operation` | The engine every change goes through |
| `internal/operation/builtin` | The operations of the core |
| `internal/packages` | APT queries, package transactions, repositories, version rules. `sources` parses source files, `pgpkey` reads keys. |
| `internal/patterns`, `data/patterns` | Software patterns and their definitions |
| `internal/desktop`, `data/desktops` | Desktops and login managers: catalog, installation, defaults, starting once, removal, profiles |
| `internal/users` | Users, groups, sudo rules, the root account |
| `internal/services` | Services through systemd or init scripts |
| `internal/sshd` | Rules and ports of the SSH server, and who can log in with them |
| `internal/sshkeys` | The user's keys and `authorized_keys` |
| `internal/remote` | SSH client: identity of servers, login, key deployment, saved servers |
| `internal/transfer` | Copying files over SFTP or SCP: plan, copy, check, history |
| `internal/network` | Who controls which link; settings for NetworkManager, Netplan and ifupdown; Wi-Fi; moving to NetworkManager |
| `internal/firewall` | Rules of UFW and firewalld, who can reach which port, and who made the rules in the kernel |
| `internal/hardware`, `data/hardware` | Devices, drivers and firmware; the NVIDIA driver and its check at the start; keys for Secure Boot. The tables say which package has which file. |
| `internal/storage` | Disks and what is on them, health, `/etc/fstab`, partitions, LVM, mirrors |
| `internal/virt` | KVM, QEMU and libvirt through `virsh`: machines, disks, networks, pools, snapshots, backups, console, moving to another computer |
| `internal/docker` | Docker Engine over its socket: containers, images, volumes, networks, settings, Compose, security check |
| `internal/cockpit` | Cockpit: installation, where it listens, its settings |
| `internal/audit` | The security audit: `gather.go` reads, `Judge` decides |
| `internal/journal` | Messages of the computer, from the journal or from log files |
| `internal/archive` | Backups of areas: collecting, the file format, comparing, restoring, encryption |
| `internal/guard` | Brute force protection: the service and its operations |
| `internal/authlog` | Successful logins from the journal or log files |
| `internal/permissions` | The privileged helper and its client |
| `internal/backup` | Backup storage |
| `internal/fsx`, `internal/execx` | Safe file writes; running tools without a shell |
| `internal/logging`, `internal/config`, `internal/validation` | Redacted logs, settings, input checks |

## How a change is made

1. The screen asks for a **plan**. The operation validates its input and lists the files, packages, accounts or services it will change.
2. The user sees the plan and confirms it. Destructive operations require typing a phrase.
3. The engine plans again. If the result differs from what was confirmed, it stops.
4. It **backs up** every file in the plan and verifies the backup.
5. It **applies** the change and **verifies** it by looking at the system again.
6. If either step fails, it **rolls back**, compares the files with the backup and checks everything else again.
7. The result is written to the log.

| Level | Rule |
|---|---|
| Read-only | Runs without confirmation |
| Reversible | Needs confirmation, and a plan that says how the change is reversed or why it cannot be |
| Destructive | Also needs the typed phrase. There is no unattended mode. |

The engine enforces these rules, not the individual operation.

Some changes have no way back, such as an upgrade. Their plan says so. If one fails, nothing is rolled back. The result is "partly done" and lists what was completed and what was not.

### Changes that could lock you out

The plan of such a change has a time limit of 5 minutes. Before the change, the engine starts a separate process that waits. If nobody confirms in time, it restores the backup. While it waits, other changes are refused. 

A restart in that time is different for each kind:

- **SSH rules** stay as they are.
- **Changes of the network, the firewall and the SSH port, and restored areas** return. The engine writes a systemd unit, `dast-return.service`, that runs before the network and the firewall start, restores the files and removes itself. Operations ask for this with `Restart` in their plan. `AtStart` does what the files alone cannot, such as correcting which services start. Without systemd this is not possible, and the plan says so.

### Secrets

A file that holds a password, such as a Wi-Fi connection, is marked `Secret` in the plan. The engine makes no backup of it, and the operation has to bring the old state back itself. The record of a waiting change is written without the password (`Discreet`).

A change can also be meant for one use, such as the desktop of the next login. It cannot be confirmed. The same process waits until it was used, until the time is over, or until the computer shuts down, and then puts the old state back.

## Desktops

Each file in `data/desktops` describes one desktop: its parts with the package names of the distributions, its sessions, and the programs that must exist. A part is *required*, *standard* or *optional*. `with` and `without` limit a part to distributions that offer, or do not offer, another package. APT decides what else is needed; the file only names what APT does not know, such as the X server that SDDM needs on Ubuntu.

A desktop counts as installed only if a session file, its program and the window manager are there. Packages alone are not enough.

DAST keeps four things apart:

| | Where it is stored |
|---|---|
| Default for everybody | LightDM and newer SDDM: a file in `/etc`. GDM: the templates of AccountsService. Older SDDM: only its memory of the last session, which changes with every login. |
| Choice of one person | AccountsService, for GDM and LightDM. SDDM has none. |
| Running session | Read from the running programs and from logind |
| Choice for one login | The places above, put back afterwards |

LightDM has a pitfall. If its login screen asks for the name instead of listing people, as on Debian, it offers the session used last by anybody, and neither the choice of the person nor the default counts. DAST says so in the plan.

`/var/lib/dast/desktops.json` lists the packages that came with each desktop and login manager. A removal suggests only those. Packages that another installed desktop or login manager lists, that were unused before, or that the computer needs to start or to be reached are excluded from the cleanup. The system's message bus is one of those: without it, every login waits for a timeout.

Installing a desktop does not upgrade installed packages in passing. Only upgrades that a new package requires are made, and the plan lists them.

## Administrator rights

The interface never runs with more rights than the user who started it. For a privileged operation it starts `sudo -- dast __helper`, once to plan and once to execute. If sudo does not remember passwords, it asks twice.

- sudo reads the password from the terminal. DAST never sees it.
- The helper reads one JSON request of at most 1 MiB and accepts only registered operations with known parameters. It has no way to run a given command.
- It handles one request and exits.
- A confirmed change runs in a second process with a session of its own, also when DAST runs as root. Ctrl-C, a closed terminal or a lost connection does not interrupt it: the change is finished, checked and logged.
- That process gives system tools the usual umask and signals, because package scripts rely on them.
- DAST refuses to start the helper if any user could have modified the program file.

Someone who can already run programs as you can replace your copy of DAST, as with any program you start through sudo. Install it in `/usr/local/bin`, owned by root, to avoid that.

### Showing something until Ctrl-C

Messages of containers can be followed as they come. Such an operation implements `Endless` and must be read-only. Its helper is started as `__helper follow`, reads one line as its request, and runs only as long as its input stays open. DAST closes the input at Ctrl-C, and the system closes it when DAST ends in any other way, so no helper stays behind. Signals alone would not do, because `sudo` may hold them back.

What such an operation sends (`Env.Output`) arrives in pieces, each after its length in four bytes. The length zero ends them, and the usual answer follows. An operation that also implements `Streamer` gets everything after the first line as `Env.Input`. The serial console of a machine uses both directions; moving a machine uses only the output.

## File safety

- Files are replaced atomically and keep owner, mode, ACLs and other attributes.
- DAST refuses to write through symbolic links, or in directories that other users can change.
- Tools are started with separate arguments, a fixed search path and a clean environment.
- Text from the system is stripped of control characters before it is shown.

## Packages

- The plan is a simulation by APT. If APT would do something else when the change starts, DAST stops.
- DAST refuses to remove essential packages itself, because APT would replace some of them with a build for another architecture.
- `apt-get` runs without questions and keeps configuration files you changed. Options that allow unsigned, held or essential packages are switched off.
- Undoing a failed installation removes packages but never purges them. Purging `docker.io` or a database would also delete data from earlier.
- A changed repository is checked alone, so a broken one elsewhere does not matter. If APT cannot use it, the old file comes back.
- DAST shows the fingerprint of a new key. APT checks the signatures. DAST never writes `trusted=yes`.

## Accounts

- Passwords go to `chpasswd` over standard input. They are not in plans, logs, arguments or messages.
- A locked account refuses passwords and SSH keys. Locking only the password would leave keys working.
- Before a home directory is deleted, DAST checks that it belongs to the user, that no one else uses it and that nothing is mounted in it.
- Sudo rules accept only programs that nobody but root can replace, and `visudo` checks them before and after.

## SSH

- DAST writes one file, `/etc/ssh/sshd_config.d/00-dast.conf`. OpenSSH uses the first value it finds, so this file comes before others. `sshd_config` itself is not edited.
- The result is read back with `sshd -T`. If another file still decides a setting, the change is undone and that file is named.
- DAST works out which administrators can log in before and after a change, and refuses rules that leave none.
- The server is reloaded, not restarted, so open sessions stay.
- **Ports** are in a file of their own, because the values of several files add up. On Ubuntu `ssh.socket` listens and reads the ports only when it starts, so there it is restarted; open sessions are processes of their own and stay.
- **A port is closed only with proof:** a session that is open now over another port, matched with the login in the journal, and that comes from another computer. Addresses of this computer, its containers and its machines do not count.
- Keys are handled with the rights of the user, without the helper. Private keys and passphrases are never shown or logged.
- A server with an unknown key is trusted only after its fingerprint was confirmed. A changed key stops the connection. There is no option to skip this.

## Network

- **One program is in charge of each link.** `Look` asks NetworkManager, networkd, Netplan and ifupdown, and compares with the kernel. A change goes only to that program. If two claim the same link, the overview says so.
- **Writers** translate the same `Settings` into each format and keep what they do not know. What cannot be kept safely is refused with the reason, for example Netplan files that contain passwords.
- **Moving from Netplan to NetworkManager** has two steps. The first changes Netplan's renderer, so its files stay the source. The second stores the connections in NetworkManager itself. It is not offered on Ubuntu, where NetworkManager keeps its connections in Netplan.
- **Addresses from the early start:** on Ubuntu 26.04 the first stage of the start asks for an address by DHCP on every card, and NetworkManager would keep it instead of a fixed one. DAST therefore writes `/etc/NetworkManager/conf.d/90-dast.conf` on such systems.
- **After a change** DAST waits until all links that worked before work again, not only the changed one, and does the same after an undo.
- **cloud-init** may write the network settings again. Moving needs the user's consent to switch that part off.

## Firewall

- **Files are read, commands change.** DAST reads the rule files of UFW and firewalld, because their command output is made for people. It changes them only with `ufw` and `firewall-cmd`.
- **Owners:** programs such as UFW, Docker, libvirt and DAST's own protection all end up in the same kernel tables. `Owners` sorts the rules for incoming connections by who made them. What is left was written by hand. DAST does not switch on a firewall next to such rules.
- **Before a change** DAST works out whether the addresses that are logged in over SSH still get through, and refuses if not.

## Hardware

- **Missing firmware** is what the kernel asked for and did not find, from its log. `data/hardware/generate.py` makes the tables that map files and devices to packages.
- **The check after a driver change:** `dast-driver.service` runs before the login manager and waits until the driver operates the card. `dast-screen.service` runs after it and waits for the login screen. A start that ends before the check is finished counts as a failure, because the computer may have frozen. On failure the default target becomes `multi-user.target`, and the reason appears at the login prompt. DAST removes the driver only when somebody chooses that. Both services are gone after the check.
- **Both services run a copy of DAST** in `/usr/local/lib/dast`, so they work if the original is moved.

## Storage

- **One rule for everything that overwrites:** `View.MayChange` refuses a device if it, its disk or anything built on it is in use: mounted, swap space, named in `/etc/fstab`, part of a volume group, RAID, ZFS or a mounted Btrfs, or opened by encryption. A disk with a part of the running system is refused even where the part itself is free.
- **Twice checked:** the plan contains a fingerprint of the disk, so a disk that changed after the plan was shown is refused. Right before writing, the disk is opened exclusively, which the kernel refuses if anything holds it.
- **What cannot be seen is refused:** if LVM does not answer, its devices count as used. A volume that is switched off, or that other volumes or snapshots depend on, is not deleted, because LVM would delete more than the plan shows.
- **Old marks** are wiped from the partitions before a new table is written, so that an old filesystem or RAID does not come back to life at the same place.
- **`/etc/fstab`:** entries use the UUID. The new file is checked with `findmnt --verify` before it is written, and then used for a real mount. Faults that were there before are not blamed on the change.
- **Mirrors:** the new disk is added before the old one is taken out.

## Docker

DAST talks to the Docker Engine over `/run/docker.sock` with Go's own HTTP client. Only Compose and the check of `daemon.json` run programs. Everything goes through the helper, because the socket gives the rights of root anyway.

- **Looking starts nothing.** A connection to the socket would start a stopped Docker, so DAST asks the service first. Podman, which answers on the same socket, is recognised and left alone.
- **Containers are addressed by their full ID,** never by a name that may belong to another one by now. The plan's fingerprint holds IDs, state, mounts and the ID of the image.
- **An undo removes only what this run made.** New containers and volumes carry the label `dast.run` with a random value. For Compose, everything that was there before is written down first.
- **Service and socket belong together.** Stopping only `docker.service` lets the next connection start it again. Before each start DAST also clears the counter of systemd that allows only three starts a minute; otherwise it could refuse the one that undoes a change.
- **A restart of Docker stops containers.** The plan lists them one by one. DAST remembers which ran and which were paused, and brings back those that Docker does not. A container that deletes itself when it stops makes the change destructive.
- **`daemon.json`** is edited setting by setting. Order and content of all others stay. Damaged files and settings that appear twice are refused. `dockerd --validate` finds only some mistakes, so DAST also restarts Docker, checks the containers, and otherwise brings back the old file.
- **Addresses:** Docker avoids only ranges that the kernel uses at that moment. DAST also looks at libvirt networks that are switched off, all routing tables, DNS servers and SSH connections. If one of these cannot be read, no range counts as free.
- **Directories for containers** are resolved first, through links and `..`, and compared by inode, so that a second mount of `/etc` is recognised too. Refused is everything inside a system directory and everything that contains one. After the start DAST checks from inside the container that it got the same directory.
- **Compose:** `docker compose config` reads the files, and DAST judges the result: every setting that opens the computer, and every one it does not know, is a point that has to be confirmed. `--dry-run` shows what would happen. Compose may neither build nor download during the start. Afterwards DAST compares the real containers with the plan and stops those that can do more.
- **Values of variables** go only into the request to Docker. Error texts and the output of Compose pass a filter that knows all values. In debug mode Docker writes requests into the journal, so DAST then refuses to pass any.
- **The security check** (`audit.go`) is a function of what was read, without access to the system.

## Virtualization

DAST runs `virsh -c qemu:///system` with exact arguments and English output, and reads XML, never tables. Definitions go to it through standard input. The language bindings of libvirt would need a C library and end the single static file.

- **Looking starts nothing.** libvirt is started by its socket and ends by itself. The first screen then reads its files. Only when you open something that needs an answer does DAST ask it. One service for everything and one for each part are both known.
- **Definitions of others stay.** DAST reads the stored definition as a tree, changes its own part, and keeps everything else, also what it does not know. It compares the definition with the one from the plan before it writes, and afterwards asks libvirt whether everything wanted is there. What libvirt adds by itself is not a deviation. What moves by itself, such as free memory and the use of disks, is not part of a plan, because a plan that changes could never be confirmed. Lists are sorted for the same reason.
- **Steps with a way back.** Each change is a list of steps, and most have one that undoes them. After a fault they are undone in reverse order. A step removes only what this run made: files are compared by their inode, machines by their UUID.
- **Disks in use:** before a disk is deleted, moved or given to a machine, DAST looks for it in all machines, their snapshots, those of single users, and all files that they are based on, by path and by inode. If one of these cannot be read, no disk counts as unused. The format of a disk is never guessed from its content, because the system inside could write something that looks like another format and leads to a file of this computer.
- **Addresses:** a new network is compared with links, routes, DNS servers, SSH connections, Docker networks and libvirt networks, also those that are switched off. Docker Management does the same in the other direction.
- **Bridges** are made in Network Management, with its trial and automatic return. Here machines can only join them.
- **UEFI settings** are kept in qcow2, because snapshots of running machines need that. Snapshots are always inside the disks: those in separate files did not work reliably in all versions, so DAST shows them and does not touch them.
- **Passwords:** that of a screen goes to libvirt only through standard input. The machine's definition then has no backup in DAST, and the plan says so. The password for cloud-init is scrambled in the interface, before anything leaves it. The small disk with it can only be read by root and QEMU; DAST offers to remove it after the first start.
- **The console** runs `virsh console` on a terminal pair of its own in the helper. The interface passes keys on and filters what comes back: colours and cursor movements stay; titles, the clipboard, mouse modes and questions that the terminal would answer are left out. Keys are passed on only after the helper has said that it is ready, because sudo may ask for a password before. Afterwards the terminal is put back.
- **Moving to another computer:** the helper reads definition, disks, UEFI settings and TPM, and sends them through its output. The interface, which holds the SSH connection, passes them to small scripts on the other side. First DAST compares processor, mainboard, firmware, memory, space, networks, names and addresses there. Each file is written under a new name, compared by SHA-256, and only then is the machine defined. After a fault everything that was sent is removed. The machine here is only read.

## Cockpit

- **The limit comes first.** The socket of Cockpit starts with its package and listens on all addresses. DAST writes a drop-in for it before the package is installed, with `ListenStream`, `IPAddressDeny=any` and one `IPAddressAllow` for each network. systemd enforces this also without a firewall.
- **The drop-in is read back strictly.** If somebody edited it, DAST says so and does not guess.
- **The firewall** gets a rule only for the chosen networks, and loses it with them.
- **The package installs more than a web page.** On Ubuntu its dependencies can put administrators into the group `libvirt`; DAST takes them out again.

## Security audit

`Judge` is a function of what was read, without access to the system, so every finding has a test. Each area has a state: findings, nothing found, partly checked or not checked. If something cannot be read, its area never counts as good. The same report is shown in the screens, as text and as JSON. The audit offers no repair of its own: a finding leads to the module that shows a plan.

## Backups of areas

A backup is an ordinary `.tar.gz`: `manifest.json` first, then each file under `files/`, and under `data/` what does not come from a file, such as accounts and definitions of libvirt.

- **Archives are hostile input.** `Read` accepts only what the manifest lists, and the manifest only paths that belong to an area. Links may lead only to places of the same area. Names, sizes, modes, duplicates, checksums and the end of the file are checked before anything else happens, and nothing is ever unpacked by name.
- **Complete or not there.** A new backup is written under another name, read back, and then renamed. What an interrupted run left is removed by the next one.
- **Secrets** are found by path and by content (`secrets.go`), and left out unless wanted. No pattern knows every secret, so it is better to leave out one file too many: a Wi-Fi or WireGuard section counts as secret even if no key is recognised in it.
- **One area at a time.** `areas` describes each one: its files, what checks them, what makes programs use them, and whether the change must return by itself. `compare` finds the differences, and the plan is made from the same result.
- **The way in over SSH** is compared before and after. The plan reads the firewall and the ports of the server as they will be (`fsx.FS.With`), and says so if a port would be closed for everybody, or the firewall switched off. If it is closed afterwards and the plan did not say it, the restore is taken back.
- **The content that was checked is the content that is written.** It stays in memory from the plan to the change, and its checksum is part of the plan.
- **Homes belong to their users,** who can put a link in the way at any moment. Everything there goes through `os.Root`, which cannot leave the directory, is compared with the plan once more, and belongs to that user afterwards. The engine makes no backup of such files. The operation saves the whole area first, as another backup.
- **Accounts** that are missing are created with `useradd`; those that exist are never changed. Numbers of the system are never given out.
- **Encryption** is the format of the program age, version 1, with a passphrase: scrypt, HKDF, HMAC-SHA-256 and ChaCha20-Poly1305, from `golang.org/x/crypto` and Go itself. Files that would need too much memory to open are refused.

## File transfers

1. **Plan.** Both sides are examined: names, rights, free space and what exists at the target. Nothing is written. Symbolic links inside directories and special files are left out and listed.
2. **Copy.** Content goes to a private file `.dast-*.part` in the target directory.
3. **Check.** The SHA-256 values of both sides are compared. If the server cannot calculate one, DAST reads the file back.
4. **Name.** Only then the file gets its name, in one step. If the name was free in the plan but is taken now, nothing is replaced.

- A part file is named after the path, size and date of its source. An interrupted copy is found again, and a changed source starts from the beginning. Because data in transit may have left holes, a copy goes on 4 MiB before the end of the part.
- After a lost connection DAST tries three times to connect again. The identity of the server is checked each time; if it changed, there is no further attempt.
- Downloads go through `os.Root`, which cannot leave the chosen directory. Names from a server that contain `/`, `..` or a zero byte are refused, and lists of files are limited.
- With SCP, the server runs small fixed scripts for everything except the content. File names are sent as numbers, so no shell can take them for a command. The name in the server's answer must be the requested one. SCP cannot continue a file.
- Without the option to keep permissions, new files get the usual ones, but never more than the source has.
- The password or opened key stays in memory until the transfer ends, for new connections. It is never written.
- Each transfer has a file in the history that is written line by line, so it is there after a crash.

## Brute force protection

`dast-guard` runs a copy of DAST that belongs to root, as a user of its own. Its only special right is to change network rules.

1. It reads the messages of the SSH server from the journal. The journal records which program wrote a message, so other programs cannot forge them. Without systemd it reads `/var/log/auth.log`, where local users can; the status screen says so.
2. User names are chosen by the attacker. The address is therefore read from the end of a message, which the server writes.
3. Addresses over the limit go into the nftables table `inet dast_guard`. The kernel ends each block by itself. IPv6 is blocked per /64.
4. Every 5 seconds the service compares the table with its list and loads it again if something removed it. Other tables are never read for changes or touched.
5. When the service stops, it removes the table.

Never blocked are the computer itself, the exceptions, and addresses from which an administrator is logged in. Everybody may ask the service for its status over a local socket; everything else needs root. DAST calls the protection active only if the service answers and its table is loaded.

Another service is added with a detector in `detect.go`, its source and its ports.

## Detection

Each probe has a time limit and reports `ok`, `absent`, `unknown` or `needs_privilege`. Network filesystems are listed but not measured, because an unreachable server would block. Detection does not contact Docker or libvirt, which could start their services.

## Adding an operation

1. Implement `operation.Operation`. `Plan` must not change anything, and `Verify` must read the real state.
2. List every file in `Plan.Files` and everything else in `Plan.Changes`. If files are not all, set `Plan.Undo` and implement `UndoVerifier`, or set `Plan.NoUndo` and implement `Reporter`. Put a fingerprint of the current state in `Plan.State`.
3. Register it in a `Registry` with a strictly decoded parameter type.
4. Call it from a screen through `App.change`.
5. Test success, failure of each step, and bad parameters. Add a VM test if it changes the system.
