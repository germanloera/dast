//go:build vmtest

package vm

import (
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/users"
)

const userPassword = "dast-vm-user-1"

func accounts(t *testing.T, m *machine) {
	files := func() string {
		return m.sh("root", "cd /etc; sha256sum passwd shadow group gshadow subuid subgid; stat -c '%a %U:%G %n' passwd shadow group gshadow; ls /home")
	}
	// Logging in on a terminal as the new user, with the password.
	login := func(name string) bool {
		out, _ := m.try("root", `python3 - <<'EOF'
import os, pty, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execvp("setpriv", ["setpriv", "--reuid", "nobody", "--clear-groups", "su", "-", "`+name+`", "-c", "id -un; echo LOGIN-OK"])
time.sleep(2); os.write(fd, b"`+userPassword+`\n")
out = b""
try:
    while True:
        b = os.read(fd, 1000)
        if not b: break
        out += b
except OSError: pass
print(out.decode())
EOF`)
		return strings.Contains(out, "LOGIN-OK")
	}

	// Through the interface, with hidden password fields.
	x := m.interactive("alice", "dumb", "dast")
	x.answer("Choice: ", menu("Users & Groups"))
	x.answer("Choice: ", "2")
	x.answer("User name", "dave")
	x.answer("Description", "Dave Test")
	x.answer("Home directory", "")
	x.answer("Login shell", "")
	x.answer("Administrator", "")
	x.answer("Password", userPassword)
	x.answer("Repeat password", userPassword)
	x.answer("Must be changed", "")
	x.answer("password for", password)
	x.expect("/home/dave")
	x.answer("Enter for more", "")
	x.answer("[no]: ", "yes")
	x.expect("The change was made and checked")
	x.stop()
	if strings.Contains(x.buf.String(), userPassword) {
		t.Error("the password was shown on the terminal")
	}
	if !login("dave") {
		t.Error("dave cannot log in")
	}

	same := func(name string) users.ModifyParams {
		return users.ModifyParams{Name: name, NewName: name, Info: "Dave Test", Home: "/home/" + name, Shell: "/bin/bash", Groups: nil}
	}
	m.want(users.LockID, users.LockParams{Name: "dave", Locked: true}, operation.Done)
	if login("dave") {
		t.Error("dave can log in although locked")
	}
	m.want(users.LockID, users.LockParams{Name: "dave"}, operation.Done)
	if !login("dave") {
		t.Error("dave cannot log in after unlocking")
	}
	m.want(users.ExpiryID, users.ExpiryParams{Name: "dave", Expires: "2020-01-01", MaxDays: 90}, operation.Done)
	if login("dave") {
		t.Error("dave can log in although expired")
	}
	m.want(users.ExpiryID, users.ExpiryParams{Name: "dave"}, operation.Done)

	m.want(users.GroupCreateID, users.GroupParams{Name: "team"}, operation.Done)
	m.want(users.GroupMembers, users.GroupParams{Name: "team", Members: []string{"dave", "bob"}}, operation.Done)
	m.want(users.GroupRenameID, users.GroupParams{Name: "team", NewName: "crew"}, operation.Done)
	p := same("dave")
	p.NewName, p.Home, p.Info, p.Groups = "david", "/home/david", "David", []string{"crew", "sudo"}
	m.want(users.ModifyID, p, operation.Done)
	has(t, m.sh("root", "id david; stat -c '%U %n' /home/david; getent group crew"), "(sudo)", "(crew)", "david /home/david", "bob")
	if !login("david") {
		t.Error("david cannot log in")
	}

	// A rule for one command, as used by the real sudo.
	m.want(users.RuleID, users.RuleParams{Who: "bob", Commands: []string{"/usr/bin/id -u"}, NoPassword: true}, operation.Done)
	if out := m.sh("bob", "sudo -n /usr/bin/id -u"); strings.TrimSpace(out) != "0" {
		t.Error(out)
	}
	if out, err := m.try("bob", "sudo -n /usr/bin/id -g"); err == nil {
		t.Errorf("bob may run more than allowed: %s", out)
	}
	m.want(users.RuleID, users.RuleParams{Who: "bob", Remove: true}, operation.Done)
	m.sh("root", "echo 'this is not a rule' > /etc/sudoers.d/broken; chmod 440 /etc/sudoers.d/broken")
	m.want(users.RuleID, users.RuleParams{Who: "bob", Commands: []string{"/usr/bin/id"}}, operation.RolledBack)
	m.sh("root", "rm /etc/sudoers.d/broken; test ! -e /etc/sudoers.d/dast-user-bob")

	// alice and david are administrators; only one of them may go.
	m.refused(users.DeleteID, users.DeleteParams{Name: "root"}, "system account")
	m.want(users.DeleteID, users.DeleteParams{Name: "david"}, operation.Done)
	m.sh("root", "test -d /home/david")
	m.refused(users.LockID, users.LockParams{Name: "alice", Locked: true}, "working administrator")
	m.refused(users.GroupMembers, users.GroupParams{Name: "sudo"}, "working administrator")
	m.want(users.GroupDeleteID, users.GroupParams{Name: "crew"}, operation.Done)

	m.want(users.CreateID, users.CreateParams{Name: "erin", Home: "/home/erin", Shell: "/bin/bash"}, operation.Done)
	m.want(users.DeleteID, users.DeleteParams{Name: "erin", Home: true}, operation.Done)
	m.sh("root", "test ! -e /home/erin")

	// A creation that fails half way: chpasswd does not work.
	before := files()
	m.sh("root", "mount --bind /bin/false /usr/sbin/chpasswd")
	m.want(users.CreateID, users.CreateParams{Name: "frank", Home: "/home/frank", Shell: "/bin/bash", Password: userPassword}, operation.RolledBack)
	m.sh("root", "umount /usr/sbin/chpasswd")
	if after := files(); after != before {
		t.Errorf("not restored:\n%s\nwas\n%s", after, before)
	}

	if out := m.sh("root", "grep -rlF '"+userPassword+"' /var/log /var/lib/dast /etc /run /home /root /tmp 2>/dev/null || true"); strings.TrimSpace(out) != "" {
		t.Errorf("the password was written to %s", out)
	}
}
