# Recovery

## Undo a change

Every change DAST makes to existing files is preceded by a backup, named in the result and in the log.

1. Start DAST and open **Backup & Restore**, then **Show and restore backups**.
2. Choose the entry "before ..." with the time of the change.
3. Choose **Restore** and check the plan.

Restoring makes a backup too, so it can also be undone. Services are not restarted: run, for example, `systemctl reload ssh` yourself.

## DAST does not start, or you are on a rescue system

Backups are ordinary files. Each one is a directory in `/var/lib/dast/backups`:

| File | Content |
|---|---|
| `manifest.json` | Path, owner, mode and checksum of every entry |
| `manifest.sha256` | Checksum of the manifest |
| `000000`, `000001`, ... | File contents, named by the `blob` field in the manifest |

To restore one file by hand, as root:

```sh
cd /var/lib/dast/backups
ls                                       # newest last
grep -B 12 '"blob"' ID/manifest.json     # find path, mode, uid, gid and blob
cp ID/000003 /etc/fstab
chown 0:0 /etc/fstab
chmod 644 /etc/fstab
```

The manifest stores the mode as a decimal number: 420 is 0644, 416 is 0640, 384 is 0600. On a rescue system, mount the disk first and put its mount point in front of the paths.

## "Failed - action needed"

The change failed and could not be undone completely, for example because the disk is full or a file is immutable (`lsattr` shows `i`). Remove the cause, then restore the backup named in the message. `/var/log/dast/dast.log` has the details.

## "The system changed after the plan was shown"

Something else modified the files before you confirmed. Nothing was done. Start the action again and check the new plan.

## Broken settings

DAST ignores a damaged settings file and says so at startup. To reset, delete `/etc/dast/config.json` or `~/.config/dast/config.json`. If the full-screen interface is unusable, start `dast --text`.

## Remove DAST

Delete the program file. Settings, backups and logs stay in the places listed in the README until you delete them.
