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
| `internal/permissions` | The privileged helper and its client |
| `internal/backup` | Backup storage |
| `internal/fsx`, `internal/execx` | Safe file writes; running tools without a shell |
| `internal/logging`, `internal/config`, `internal/validation` | Redacted logs, settings, input checks |

## How a change is made

1. The screen asks for a **plan**. The operation validates its input and lists the files it will change.
2. The user sees the plan and confirms it. Destructive operations require typing a phrase.
3. The engine plans again. If the result differs from what was confirmed, it stops.
4. It **backs up** every file in the plan and verifies the backup.
5. It **applies** the change and **verifies** it by looking at the system again.
6. If either step fails, it **rolls back** and compares the files with the backup.
7. The result is written to the log.

| Level | Rule |
|---|---|
| Read-only | Runs without confirmation |
| Reversible | Needs confirmation, and a plan that names what to back up |
| Destructive | Also needs the typed phrase. There is no unattended mode. |

The engine enforces these rules, not the individual operation.

## Administrator rights

The interface never runs with more rights than the user who started it. For a privileged operation it starts `sudo -- dast __helper`, once to plan and once to execute. If sudo does not remember passwords, it asks twice.

- sudo reads the password from the terminal. DAST never sees it.
- The helper reads one JSON request of at most 1 MiB and accepts only registered operations with known parameters. It has no way to run a given command.
- It handles one request and exits. Ctrl-C or a closed terminal does not interrupt a change half way.
- DAST refuses to start the helper if any user could have modified the program file.

Someone who can already run programs as you can replace your copy of DAST, as with any program you start through sudo. Install it in `/usr/local/bin`, owned by root, to avoid that.

## File safety

- Files are replaced atomically and keep owner, mode, ACLs and other attributes.
- DAST refuses to write through symbolic links, or in directories that other users can change.
- Tools are started with separate arguments, a fixed search path and a clean environment.
- Text from the system is stripped of control characters before it is shown.

## Detection

Each probe has a time limit and reports `ok`, `absent`, `unknown` or `needs_privilege`. Network filesystems are listed but not measured, because an unreachable server would block. Detection does not contact Docker or libvirt, which could start their services.

## Adding an operation

1. Implement `operation.Operation`. `Plan` must not change anything, and `Verify` must read the real state.
2. List every file in `Plan.Files`. Put a fingerprint of the current state in `Plan.State`.
3. Register it in a `Registry` with a strictly decoded parameter type.
4. Call it from a screen through `App.change`.
5. Test success, failure of each step, and bad parameters. Add a VM test if it changes the system.
