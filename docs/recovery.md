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

## Restore an area of the configuration without DAST

Backups of areas are the files `areas-ID.tar.gz` in `/var/lib/dast/backups`. `tar` opens them. As root, with the SSH server as example:

```sh
mkdir /root/old && cd /root/old
tar -xpzf /var/lib/dast/backups/areas-ID.tar.gz
less manifest.json                       # what is in it, and what was left out
diff -r files/etc/ssh /etc/ssh
cp -p files/etc/ssh/sshd_config /etc/ssh/
sshd -t && systemctl reload ssh
```

Never unpack such a file directly over `/`. If you got it from somebody else, look at the files first.

- A copy that ends in `.age` is encrypted: `age -d FILE.tar.gz.age > FILE.tar.gz` asks for the passphrase. Without the passphrase there is no way in.
- `data/users.json` lists the accounts, for `groupadd` and `useradd`.
- `data/net`, `data/pool` and `data/machine` hold definitions: `virsh -c qemu:///system net-define`, `pool-define` or `define` with the name of the file.
- `data/disks.json` says only where the backups of whole machines were.

## Restoring an area was interrupted

What can lock you out returns by itself after 5 minutes, or when the computer restarts. For other areas, open **Backup & Restore**, **Show and restore backups**, and restore the entry "before archive.restore". Files in home directories, projects of Docker Compose and definitions of libvirt are in **Backups of areas**, in the entry "before restoring ...".

## An installation was interrupted

Open **Software & Packages** and choose **Repair**. By hand, as root:

```sh
dpkg --configure -a
apt-get --fix-broken install
```

If a package script keeps failing, its message is in `/var/log/apt/term.log`.

## A repository breaks updates

DAST puts the old file back if a change it made does not work. For other repositories, open **Repositories** and disable the one named in the message. By hand, move its file out of `/etc/apt/sources.list.d` and run `apt-get update`.

## Nobody can log in or use sudo

DAST keeps at least one working administrator, but other programs do not. Start the computer in recovery mode, or from a rescue system, and get a root shell. Then:

```sh
mount -o remount,rw /
usermod -aG sudo NAME          # administrator rights
passwd NAME                    # new password
usermod -U -e '' NAME          # remove a lock
```

If a file in `/etc/sudoers.d` is damaged, `visudo -c` names it. To go back to the accounts before a change by DAST, restore `/etc/passwd`, `/etc/shadow`, `/etc/group` and `/etc/gshadow` together from the backup "before users...", as described above.

## Locked out of SSH

A change to the SSH rules returns by itself after 5 minutes if nobody confirms it. Wait, then log in again.

After that, log in at the computer itself or through your provider's console, and remove DAST's rules as root:

```sh
mv /etc/ssh/sshd_config.d/00-dast.conf /root/
sshd -t && systemctl reload ssh
```

## SSH does not answer after its port was changed

An unconfirmed change returns by itself after 5 minutes, and when the computer restarts. DAST keeps the old port open until you close it, so try both: `ssh -p PORT NAME@COMPUTER`.

If you closed the old port and cannot reach the new one, something between the computers may block it, such as a router or the firewall of a provider. Log in at the computer itself and go back to port 22 as root:

```sh
rm -f /etc/ssh/sshd_config.d/00-dast-port.conf /etc/systemd/system/ssh.socket.d/00-dast-port.conf
systemctl daemon-reload
sshd -t
systemctl restart ssh.socket 2>/dev/null || systemctl restart ssh    # the first on Ubuntu
ufw allow 22/tcp                                                     # or: firewall-cmd --add-port=22/tcp
```

## Cockpit cannot be reached, or too many can reach it

Open **Cockpit** and look at **Who can connect**. Cockpit that DAST installed answers only this computer until you name networks. From elsewhere, use `ssh -L 9090:localhost:9090 NAME@COMPUTER` and open `https://localhost:9090`.

By hand, as root:

```sh
systemctl disable --now cockpit.socket                       # off
cat /etc/systemd/system/cockpit.socket.d/90-dast.conf        # the limits
systemctl status cockpit.socket                              # why it does not start
```

Without that file Cockpit listens on all addresses. Switch it off before you delete the file.

## The network does not work after a change

A change to the network returns by itself after 5 minutes if nobody confirms it, and also when the computer restarts before that. So wait, or restart it.

If you confirmed the change, log in at the computer itself, find the backup from before the change in **Backup & Restore** and restore it. Then have the program in charge read its files again, as root:

```sh
netplan apply                                        # Netplan
nmcli connection reload && nmcli connection up NAME  # NetworkManager
ifdown --force eth0; ifup eth0                       # ifupdown
```

A wireless connection with a password has no backup, because backups hold no passwords. Connect again instead.

## The firewall locks you out

A change to the firewall returns in the same way. If you confirmed it, log in at the computer itself and switch the firewall off as root:

```sh
ufw disable
systemctl disable --now firewalld    # if firewalld is used
```

This does not remove the blocks of the brute force protection. See the next section.

## An address is blocked

Log in from another address, or at the computer itself. Open **Security & SSH**, **Brute Force Protection**, **Blocked addresses** and choose **Unblock**. Add the address to **Never blocked** so that it does not happen again.

Without DAST, stopping the service ends all blocks at once:

```sh
systemctl stop dast-guard
nft delete table inet dast_guard    # only if the service could not clean up
```

The blocks return when the service starts again, unless their time is over. `systemctl disable --now dast-guard` keeps it off.

If an address still cannot connect, something else blocks it, for example Fail2ban (`fail2ban-client unban ADDRESS`) or the SSH server itself, which refuses addresses for a short time after failed logins.

## The root password is locked

Other administrators can still use `sudo`. To unlock it, open **Root Account** or run `sudo usermod -U root`.

With a locked root password, recovery mode often offers no shell. Start from other media, mount the disk, and run `chroot /mnt passwd root`.

## The connection was lost during a change

DAST finishes the change anyway. Log in again and look at the last entries in **Logs & Diagnostics**, **Changes made with DAST**, or `/var/log/dast/dast.log`.

## The login screen does not appear, or a desktop does not start

Press Ctrl+Alt+F3 for a text console, or log in through SSH. `journalctl -b -u display-manager` shows why the login manager failed.

- **Another desktop:** choose it in the session menu of the login screen.
- **Another login manager:** open **Desktop Environment Manager**, **Login Managers** and make an installed one the default. By hand, for LightDM:

  ```sh
  echo /usr/sbin/lightdm > /etc/X11/default-display-manager
  ln -sf /lib/systemd/system/lightdm.service /etc/systemd/system/display-manager.service
  systemctl daemon-reload
  ```

  For SDDM the two paths are `/usr/bin/sddm` and `sddm.service`, for GDM `/usr/sbin/gdm3` and `gdm3.service`.
- **No graphics at the next start:** choose **Disable Graphical Startup**, or run `systemctl set-default multi-user.target`. `systemctl set-default graphical.target` is the way back.

Earlier defaults are in **Backup & Restore**, in the entries "before desktop...".

## The computer starts in text mode after a driver was installed

The message above the login prompt gives the reason. Log in, run `sudo dast` and open **Hardware & Drivers**, **Graphics drivers**. **Back to the free driver** removes the driver and starts the graphics again at the next start. **Check the driver again** tries it once more.

If the screen stays black and no text appears:

1. Try Ctrl+Alt+F3, or log in through SSH.
2. Otherwise restart. Hold Shift, or press Esc, until the boot menu appears. Press `e`, add this to the end of the line that starts with `linux`, and press Ctrl+X:

   ```
   systemd.unit=multi-user.target modprobe.blacklist=nvidia,nvidia_drm,nvidia_modeset
   ```

Without DAST: `apt-get purge 'nvidia-*'`, then `systemctl set-default graphical.target`. Delete `/etc/issue.d/dast-driver.issue` and `/etc/motd.d/dast-driver` to remove the message. `/var/lib/dast/driver.json` records what was installed.

## The blue screen for the Secure Boot key did not appear, or was missed

The request is valid for one start only. Prepare the key again under **Graphics drivers**, **Key for Secure Boot**. Until it is confirmed, a driver that was built on this computer is not loaded.

## The computer does not start because a disk is missing

Entries made with DAST do not stop the start, unless **Start only with it** was chosen. For other entries the computer shows "You are in emergency mode". Log in as root there, then:

```sh
mount -o remount,rw /
nano /etc/fstab     # put # in front of the line, or add nofail to its options
systemctl reboot
```

If root has no password, start from a rescue system instead. Earlier versions of the file are in **Backup & Restore**.

## A partition was deleted, or a new partition table was made

DAST saves the old table in `/var/lib/dast/tables`. `sfdisk /dev/DISK < FILE.sfdisk` writes it back, on a disk that is not in use. This brings back only where the partitions were. DAST also wiped the marks of the filesystems, and a new filesystem overwrites data, so use a backup for the content. Without one, stop using the disk before you try recovery tools.

## A disk of a mirror failed

The data stays usable. Under **Storage Management**, **Mirrors (RAID)**, choose the failed disk and **Replace by another device**. If it is gone already, choose **Fill the empty place**. The other disk is the only copy until that is finished.

## A desktop was chosen for one login, and the old choice did not return

It returns after the login, after 15 minutes, or when the computer shuts down. If the computer lost power in that time, the choice stays. Choose your usual desktop on the login screen once.

## A file transfer was interrupted

Open **SCP - Secure Copy** and choose **Continue or retry**. Files that arrived are not copied again, and large ones go on where they stopped.

A file with its normal name is always complete. Incomplete ones are called `.dast-*.part` and stay in the target directory until you continue. If you do not want to, delete them there:

```sh
find DIRECTORY -name '.dast-*.part' -delete
```

## A file was replaced by a transfer

If you chose **keep old**, the previous version is next to the new one, with the date of the transfer: `NAME.20261212-153000.dast-old`. Rename it to get it back. With **replace** there is no old version.

## Docker does not start any more

DAST brings back the old `/etc/docker/daemon.json` if Docker does not start with new settings. If it does not start for another reason, `journalctl -u docker -n 30` shows why. Earlier versions of the file are in **Backup & Restore**. After several attempts systemd refuses more of them for a while:

```sh
systemctl reset-failed docker.service docker.socket
systemctl restart docker.socket docker.service
```

## A container is gone, but its data should still be there

Data in volumes stays until the volume itself is deleted. `docker volume ls` lists them; those without a name have 64 letters and digits. The files are in `/var/lib/docker/volumes/NAME/_data`. Give the volume to a new container at the same place as before. Changes outside of volumes are lost with the container.

## Docker was removed

Images, containers and volumes stay in `/var/lib/docker`. They are there again after a new installation, under **Docker Management**, **Install Docker**. `apt-get purge docker.io` deletes them.

## A virtual machine does not start, or was changed wrongly

`virsh -c qemu:///system start NAME` shows the reason, and `/var/log/libvirt/qemu/NAME.log` has the messages of QEMU. Earlier definitions are in **Backup & Restore**, or in `/var/lib/dast/backups` as described above. libvirt does not notice a file that was only copied back, so give it the file:

```sh
virsh -c qemu:///system define /root/old-definition.xml
```

If the machine has a password for its screen, DAST keeps no copy of the definition.

## A virtual machine was deleted, but its disks are still there

Deleting keeps the disks unless you marked them. They are in the storage pool, usually `/var/lib/libvirt/images`. In DAST choose **Create a machine**, **An existing disk**, and the same firmware as before. The settings of UEFI and the content of the TPM are gone; a disk encrypted with the TPM then needs its recovery key.

## Get a machine back from a backup without DAST

Each backup is a directory in `/var/backups/machines`:

| File | Content |
|---|---|
| `backup.json` | Name, time, and the SHA-256 of all files |
| `machine.xml` | The definition |
| `vda.qcow2` and the like | The disks, always as qcow2 |
| `nvram.qcow2` or `nvram.raw` | Settings of UEFI, if the machine uses it |
| `tpm-...` | Content of the TPM, if there is one |

As root, with the machine `web` as example:

```sh
cd /var/backups/machines/web-20260102-030405
grep -A 2 '"name"' backup.json; sha256sum *     # compare
cp vda.qcow2 /var/lib/libvirt/images/web.qcow2
cp nvram.qcow2 /var/lib/libvirt/qemu/nvram/web_VARS.qcow2
cp machine.xml /root/web.xml
nano /root/web.xml      # put these paths into <source file=...> and <nvram ...>
virsh -c qemu:///system define /root/web.xml
virsh -c qemu:///system start web
```

If the disk had the format `raw` before, also change `type='raw'` to `type='qcow2'` in its `<driver>` line. The files of a TPM belong into `/var/lib/libvirt/swtpm/UUID/tpm2/`, named as in `backup.json`. The directory with the UUID needs the mode 711. A TPM that was written on a newer system cannot be read on an older one; the machine then starts only after its TPM is taken away.

## A machine stands still after a backup

With the guest agent, DAST stops the filesystems in the machine for a moment and then lets them go on, several times if needed. If its message says that this failed, run `virsh -c qemu:///system domfsthaw NAME`. If that does not help either, restart the machine.

## Moving a machine was interrupted

DAST removes what it has sent, if it still reaches the other computer. If not, its message names what may be left there. Look with `virsh -c qemu:///system list --all` whether the machine is defined, remove it with `virsh -c qemu:///system undefine NAME --nvram`, and then delete the files. The machine here is unchanged.

## The keyboard or the screen is strange after a console

Type `reset` and press Enter, even if you do not see what you type.

## "Partly done"

The change failed and has no way back, for example an update. The message lists what was completed and what is missing. For packages, use **Repair**. For a service that did not restart, look at its log in **Services**.

## "Failed - action needed"

The change failed and could not be undone completely, for example because the disk is full or a file is immutable (`lsattr` shows `i`). Remove the cause, then restore the backup named in the message. `/var/log/dast/dast.log` has the details.

## "The system changed after the plan was shown"

Something else modified the files before you confirmed. Nothing was done. Start the action again and check the new plan.

## Broken settings

DAST ignores a damaged settings file and says so at startup. To reset, delete `/etc/dast/config.json` or `~/.config/dast/config.json`. If the full-screen interface is unusable, start `dast --text`.

## Remove DAST

First open **Brute Force Protection** and choose **Remove the protection**, if you use it: it has a service of its own. Then delete the program file. Settings, backups and logs stay in the places listed in the README until you delete them.
