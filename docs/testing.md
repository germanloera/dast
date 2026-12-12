# Testing

## On your own machine

`make check` changes nothing outside temporary directories. It covers:

- every step of the operation engine, including failed and dishonest rollbacks
- backups: damage, file type changes, secrets, attributes
- requests to the helper, with malformed, unknown and oversized input
- detection on file trees for Debian stable, testing and unstable, Ubuntu LTS, Linux Mint, LMDE and MX Linux with sysvinit
- the screens in both interfaces, from menu to finished change

To try DAST by hand without risk, use `dast --dry-run`.

## In virtual machines

`make test-vm` boots Debian 13 and Ubuntu 26.04 cloud images with KVM. Images are checked against the published checksums. Each run works on a throwaway copy that is reachable only from your machine.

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
| serial console | Both interfaces work at a serial login |

"Failed verify" uses the small program in `tests/vm/faultop`, because no real operation fails that step on demand. It uses the same engine but is not part of DAST.

The check for changed files skips places the system writes to by itself, such as the journal, package caches and the time service.

## Not tested

- **ARM64:** the program is built but has never been run.
- **Linux Mint, LMDE, MX Linux, Debian testing and unstable:** only with file trees written by hand, not on running systems.
- **Pop!_OS, elementary OS, Zorin OS, Kali Linux:** not at all.
- **Desktops, Docker, libvirt and Cockpit:** the test machines have none of them. Detection of desktops and libvirt was compared by hand on one Debian 13 desktop.
