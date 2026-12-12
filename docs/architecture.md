# Architecture

## Packages

| Package | Responsibility |
|---|---|
| `cmd/dast` | Command line |
| `internal/bootstrap` | Choose the interface, open logs, start the helper or the screens |
| `internal/app` | Menus and screens. Never writes files or runs commands itself. |
| `internal/ui` | Screen model, with the renderers `ui/tui` and `ui/text` |
| `internal/detection` | Read-only probes |
| `internal/compatibility` | What the distribution supports and through which component |
| `internal/operation` | The engine every change goes through |
| `internal/operation/builtin` | The operations of the core |
| `internal/packages` | APT queries, package transactions, repositories, version rules. `sources` parses source files, `pgpkey` reads keys. |
| `internal/patterns`, `data/patterns` | Software patterns and their definitions |
| `internal/users` | Users, groups, sudo rules |
| `internal/services` | Services through systemd or init scripts |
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

## Administrator rights

The interface never runs with more rights than the user who started it. For a privileged operation it starts `sudo -- dast __helper`, once to plan and once to execute. If sudo does not remember passwords, it asks twice.

- sudo reads the password from the terminal. DAST never sees it.
- The helper reads one JSON request of at most 1 MiB and accepts only registered operations with known parameters. It has no way to run a given command.
- It handles one request and exits.
- A confirmed change runs in a second process with a session of its own, also when DAST runs as root. Ctrl-C, a closed terminal or a lost connection does not interrupt it: the change is finished, checked and logged.
- That process gives system tools the usual umask and signals, because package scripts rely on them.
- DAST refuses to start the helper if any user could have modified the program file.

Someone who can already run programs as you can replace your copy of DAST, as with any program you start through sudo. Install it in `/usr/local/bin`, owned by root, to avoid that.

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

## Detection

Each probe has a time limit and reports `ok`, `absent`, `unknown` or `needs_privilege`. Network filesystems are listed but not measured, because an unreachable server would block. Detection does not contact Docker or libvirt, which could start their services.

## Adding an operation

1. Implement `operation.Operation`. `Plan` must not change anything, and `Verify` must read the real state.
2. List every file in `Plan.Files` and everything else in `Plan.Changes`. If files are not all, set `Plan.Undo` and implement `UndoVerifier`, or set `Plan.NoUndo` and implement `Reporter`. Put a fingerprint of the current state in `Plan.State`.
3. Register it in a `Registry` with a strictly decoded parameter type.
4. Call it from a screen through `App.change`.
5. Test success, failure of each step, and bad parameters. Add a VM test if it changes the system.
