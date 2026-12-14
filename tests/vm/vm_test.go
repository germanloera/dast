//go:build vmtest

package vm

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/operation"
)

func TestMachines(t *testing.T) {
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	fault := filepath.Join(t.TempDir(), "faultop")
	if out, err := exec.Command("go", "build", "-mod=vendor", "-o", fault, "./faultop").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	for _, img := range images {
		t.Run(img.name, func(t *testing.T) {
			t.Parallel()
			m := boot(t, img)
			m.copy(bin, "/usr/local/bin/dast", "755")
			m.copy(fault, "/root/faultop", "700")
			for _, s := range []struct {
				name string
				run  func(*testing.T, *machine)
			}{
				{"detection", detection}, {"dry run", dryRun}, {"root", asRoot}, {"sudo user", sudoUser}, {"full screen", fullScreen},
				{"no sudo rights", noRights}, {"failed apply", failedApply}, {"failed verify", failedVerify}, {"helper", helper},
				{"packages", packageLife}, {"interrupted packages", packageTrouble}, {"repositories", repositories}, {"lost connection", lostConnection}, {"patterns", softwarePatterns}, {"desktop packages", desktopPackages}, {"accounts", accounts}, {"services", serviceControl},
				{"ssh policies", sshPolicies}, {"root account", rootAccount}, {"key deployment", deployKeys}, {"brute force", bruteForce},
				{"serial console", serialConsole}, {"sudo missing", sudoMissing}, // last: removes sudo
			} {
				t.Run(s.name, func(t *testing.T) {
					c := *m
					c.t = t
					s.run(t, &c)
				})
			}
		})
	}
}

// menu returns the number of a module in the main menu.
func menu(label string) string {
	for _, m := range app.Modules {
		if m.Label == label {
			return strconv.Itoa(m.Number)
		}
	}
	panic("no module " + label)
}

// key is the key of a module in the full-screen menu, where letters follow 9.
func key(label string) string {
	n, _ := strconv.Atoi(menu(label))
	if n > 9 {
		return string(rune('a' + n - 10))
	}
	return strconv.Itoa(n)
}

func has(t *testing.T, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("missing %q in:\n%s", w, s)
		}
	}
}

// changed lists files whose content or metadata changed since the last mark.
// What the running system or a login writes by itself is left out.
// Ubuntu fetches meta-release-lts at a login, also without DAST.
func (m *machine) mark() { m.t.Helper(); m.sh("root", "touch /run/mark; sleep 1.1") }
func (m *machine) changed() string {
	m.t.Helper()
	return strings.TrimSpace(m.sh("root", `find / -xdev \( -path /var/log/journal -o -path /var/lib/systemd -o -path /var/lib/private -o -path /tmp -o -path /var/tmp \
		-o -path /var/lib/cloud -o -path /var/lib/chrony -o -path /var/lib/apt -o -path /var/cache -o -path /var/lib/snapd -o -path /snap \) -prune -o -type f -cnewer /run/mark \
		! -path '/var/log/*' ! -name motd.legal-displayed ! -path /var/lib/update-manager/meta-release-lts -print; find /var/log/dast /var/lib/dast /etc/dast -cnewer /run/mark 2>/dev/null || true`))
}

func detection(t *testing.T, m *machine) {
	m.mark()
	user, root := m.sh("alice", "dast --report"), m.sh("root", "dast --report")
	js := m.sh("root", "dast --report --json")
	if c := m.changed(); c != "" {
		t.Errorf("detection changed files:\n%s", c)
	}
	has(t, user, "services         systemd", "dast-vm", "alice", "/dev/vda")
	has(t, root, "SSH server")
	var r struct {
		Checks map[string]struct {
			Status string
			Notes  []string
		}
		Accounts struct{ Admins []string }
		Desktop  struct {
			Logins []struct {
				User   string
				Remote bool
			}
		}
		Ports []struct {
			Port    int
			Process string
		}
	}
	if err := json.Unmarshal([]byte(js), &r); err != nil {
		t.Fatal(err)
	}
	for id, c := range r.Checks {
		t.Logf("%s: %s %v", id, c.Status, c.Notes)
		if c.Status == "unknown" || c.Status == "needs_privilege" {
			t.Errorf("as root, %s is %s %v", id, c.Status, c.Notes)
		}
	}
	if len(r.Accounts.Admins) != 1 || r.Accounts.Admins[0] != "alice" {
		t.Errorf("admins %v", r.Accounts.Admins)
	}
	if l := r.Desktop.Logins; len(l) == 0 || l[0].User != "root" || !l[0].Remote {
		t.Errorf("the login of this test is missing: %+v", l)
	}
	ssh := false
	for _, p := range r.Ports {
		ssh = ssh || p.Port == 22 && p.Process != ""
	}
	if !ssh {
		t.Errorf("SSH port without program: %+v", r.Ports)
	}
}

func dryRun(t *testing.T, m *machine) {
	m.mark()
	for _, u := range []string{"root", "bob"} {
		out := m.sh(u, `printf '`+menu("Settings")+`\ntext\nno\n9\ndebug\n\n\n`+menu("Backup & Restore")+`\n1\n1\n\n\n\n\n0\n0\n' | dast --dry-run --text`)
		has(t, out, "Dry run - this would happen", "/etc/dast/config.json", "Back up ")
	}
	if c := m.changed(); c != "" {
		t.Errorf("dry run changed files:\n%s", c)
	}
}

const statA = "stat -c '%a %U:%G' /etc/dast-a; getfattr --absolute-names -n user.test --only-values /etc/dast-a 2>/dev/null || python3 -c 'import os;print(os.getxattr(\"/etc/dast-a\",\"user.test\").decode())'; cat /etc/dast-a"

func asRoot(t *testing.T, m *machine) {
	m.sh("root", `printf one > /etc/dast-a; chown alice:bob /etc/dast-a; chmod 640 /etc/dast-a
		python3 -c 'import os;os.setxattr("/etc/dast-a","user.test",b"attr")'`)
	before := m.sh("root", statA)
	has(t, m.sh("root", `printf '`+menu("Backup & Restore")+`\n1\n99\n0\n0\n0\n' | dast --text`), "Please enter a number")
	x := m.interactive("root", "dumb", "dast --text")
	x.answer("Choice: ", menu("Backup & Restore"))
	x.answer("Choice: ", "1")
	x.expect("Other files")
	x.answer("Choice: ", lastItem(x, "Other files"))
	x.answer("Paths", "/etc/dast-a")
	x.answer("Description", "first")
	x.answer("Include secrets", "")
	x.answer("[no]: ", "yes")
	x.expect("The change was made and checked")
	x.answer("go back: ", "")
	m.sh("root", "printf two > /etc/dast-b; mv /etc/dast-b /etc/dast-a; chmod 600 /etc/dast-a")
	restoreNewest(x, "")
	if after := m.sh("root", statA); after != before {
		t.Errorf("restored as\n%s\nbut was\n%s", after, before)
	}
	has(t, m.sh("root", "stat -c '%a %U' /var/lib/dast/backups /var/log/dast/dast.log; cat /var/log/dast/dast.log"), "700 root", "600 root", `"operation completed"`, `"actor":"root"`)
}

// lastItem returns the number of a menu entry that was already printed.
func lastItem(x *terminal, label string) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	lines := strings.Split(x.buf.String(), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if n, rest, ok := strings.Cut(strings.TrimSpace(lines[i]), ". "); ok && strings.HasPrefix(rest, label) {
			return n
		}
	}
	x.t.Fatalf("no menu entry %q", label)
	return ""
}

// restoreNewest starts in the backup menu and leaves the program.
func restoreNewest(x *terminal, sudo string) {
	x.t.Helper()
	x.answer("Choice: ", "2")
	if sudo != "" {
		x.answer("assword", sudo)
	}
	x.expect("Choose a backup")
	x.answer("Choice: ", "1")
	x.expect("shows every change first")
	x.answer("Choice: ", "2")
	x.answer("[no]: ", "yes")
	x.expect("The change was made and checked")
	x.answer("go back: ", "")
	x.expect("Choose a backup")
	x.answer("Choice: ", "0")
	x.answer("Choice: ", "0")
	x.answer("Choice: ", "0")
	x.expect("EXIT=0")
}

func sudoUser(t *testing.T, m *machine) {
	x := m.interactive("alice", "dumb", "dast")
	x.expect("Using text menus")
	x.answer("Choice: ", menu("Settings"))
	x.answer("Interface", "")
	x.answer("Colors", "")
	x.answer("Time limit", "9")
	x.answer("Log level", "")
	x.answer("Parallel files", "")
	x.answer("assword", password)
	x.expect("/etc/dast/config.json")
	x.answer("[no]: ", "yes")
	x.expect("The change was made and checked")
	x.answer("go back: ", "")
	x.answer("go back: ", "")
	x.answer("Choice: ", "0")
	x.expect("EXIT=0")
	out := m.sh("root", "cat /etc/dast/config.json; stat -c '%a %U:%G' /etc/dast /etc/dast/config.json; grep settings.save /var/log/dast/dast.log; ps -ef")
	has(t, out, `"probe_timeout_seconds": 9`, "755 root:root", "644 root:root", `"actor":"alice (uid `)
	if strings.Contains(out, "__helper") {
		t.Error("the helper is still running")
	}
	if strings.Contains(m.sh("root", "cat /var/log/dast/dast.log ~alice/.local/state/dast/dast.log"), password) {
		t.Error("password in a log")
	}
}

func fullScreen(t *testing.T, m *machine) {
	x := m.interactive("alice", "xterm", "dast")
	x.see("Backup & Restore")
	x.send(key("Backup & Restore"))
	x.see("Show and restore backups")
	x.send("2")
	x.answer("assword", password) // the terminal is handed to sudo
	x.see("Choose a backup")
	x.send("\x1b")
	x.see("Show and restore backups")
	x.send("\x03")
	x.expect("EXIT=0")
}

func noRights(t *testing.T, m *machine) {
	m.mark()
	x := m.interactive("bob", "dumb", "dast")
	x.answer("Choice: ", menu("Settings"))
	x.answer("Interface", "")
	x.answer("Colors", "")
	x.answer("Time limit", "30")
	x.answer("Log level", "")
	x.answer("Parallel files", "")
	if _, err := m.try("root", "grep -q '^ID=ubuntu' /etc/os-release"); err != nil {
		x.answer("assword", password) // Ubuntu's sudo refuses without asking
	}
	x.expect("administrator rights were not granted")
	x.expect("Nothing was changed")
	x.answer("go back: ", "")
	x.answer("Choice: ", "0")
	x.expect("EXIT=0")
	for _, l := range strings.Fields(m.changed()) {
		if !strings.HasPrefix(l, "/home/bob/") {
			t.Errorf("changed %s", l)
		}
	}
}

func failedApply(t *testing.T, m *machine) {
	m.sh("root", "printf a1 > /etc/dast-1; printf b1 > /etc/dast-2")
	x := m.interactive("root", "dumb", "dast --text")
	x.answer("Choice: ", menu("Backup & Restore"))
	x.answer("Choice: ", "1")
	x.expect("Other files")
	x.answer("Choice: ", lastItem(x, "Other files"))
	x.answer("Paths", "/etc/dast-1 /etc/dast-2")
	x.answer("Description", "")
	x.answer("Include secrets", "")
	x.answer("[no]: ", "yes")
	x.expect("The change was made and checked")
	x.answer("go back: ", "")
	// The second file cannot be replaced, so the first must be put back.
	m.sh("root", "printf a2 > /etc/dast-1; printf b2 > /etc/dast-2; chattr +i /etc/dast-2")
	x.answer("Choice: ", "2")
	x.expect("Choose a backup")
	x.answer("Choice: ", "1")
	x.expect("shows every change first")
	x.answer("Choice: ", "2")
	x.answer("[no]: ", "yes")
	x.expect("Failed and undone")
	x.stop()
	out := m.sh("root", "cat /etc/dast-1 /etc/dast-2; ls -A /etc | grep -c '^.dast-' || true; chattr -i /etc/dast-2; rm /etc/dast-1 /etc/dast-2; grep backup.restore /var/log/dast/dast.log | tail -1")
	has(t, out, "a2b20", "operation failed and was rolled back")
}

func failedVerify(t *testing.T, m *machine) {
	out := m.sh("root", "printf good > /etc/dast-vmtest; chmod 600 /etc/dast-vmtest; /root/faultop; echo; cat /etc/dast-vmtest; stat -c ' %a' /etc/dast-vmtest; ls /etc/dast-vmtest*; rm /etc/dast-vmtest")
	has(t, out, string(operation.RolledBack), "good 600")
	if strings.Contains(out, "vmtest.new") {
		t.Error("new file was left behind")
	}
}

func helper(t *testing.T, m *machine) {
	m.mark()
	version := strings.Fields(m.sh("root", "dast --version"))[1]
	req := func(action, op, params, digest string) string {
		return `{"version":"` + version + `","action":"` + action + `","operation":"` + op + `","params":` + params + `,"confirm":{"digest":"` + digest + `"},"dry_run":false}`
	}
	conf := `{"interface":"tui","color":true,"probe_timeout_seconds":3,"log_level":"info"}`
	for name, c := range map[string]struct{ in, want string }{
		"garbage":       {"rm -rf /", "invalid parameters"},
		"empty":         {"", "invalid parameters"},
		"unknown":       {req("execute", "shell.run", "{}", ""), "unknown operation"},
		"extra field":   {strings.Replace(req("plan", "backup.list", "{}", ""), "{", `{"command":"id",`, 1), "unknown field"},
		"outside /etc":  {req("plan", "backup.create", `{"roots":["/root"],"reason":"","secrets":true}`, ""), "outside /etc"},
		"no digest":     {req("execute", "settings.save", conf, ""), "refused"},
		"wrong digest":  {req("execute", "settings.save", conf, strings.Repeat("0", 64)), "refused"},
		"wrong version": {strings.Replace(req("plan", "backup.list", "{}", ""), version, "v0", 1), "restart"},
	} {
		if out := m.sh("root", "dast __helper <<'EOF'\n"+c.in+"\nEOF"); !strings.Contains(out, c.want) {
			t.Errorf("%s: %s", name, out)
		}
	}
	if out, err := m.try("alice", "echo '{}' | dast __helper"); err == nil || !strings.Contains(out, "needs root") {
		t.Errorf("ran without root: %s", out)
	}
	for _, l := range strings.Fields(m.changed()) {
		if !strings.HasPrefix(l, "/var/log/dast") {
			t.Errorf("a refused request changed %s", l)
		}
	}
	// A program that everybody can modify must not be started through sudo.
	m.sh("root", "cp /usr/local/bin/dast /opt/dast-open; chmod 777 /opt/dast-open")
	x := m.interactive("alice", "dumb", "/opt/dast-open")
	x.answer("Choice: ", menu("Backup & Restore"))
	x.answer("Choice: ", "2")
	x.expect("refusing to run DAST as root")
	x.stop()
	m.sh("root", "rm /opt/dast-open")
}

func serialConsole(t *testing.T, m *machine) {
	x := m.console()
	x.send("\r")
	x.answer("login: ", "root")
	x.answer("assword: ", password)
	x.expect("# ")
	x.send("stty size; echo TERM=$TERM; dast; echo EXIT=$?\r")
	x.expect("EXIT=$?") // the echo of the command line
	x.see("Backup & Restore")
	x.send(key("System Overview"))
	x.see("Operating system")
	x.send("\x03")
	x.expect("EXIT=0")
	x.send("dast --text\r")
	x.expect("0. Exit")
	x.answer("Choice: ", "0")
	x.expect("# ")
	x.send("exit\r")
}

func sudoMissing(t *testing.T, m *machine) {
	m.sh("root", "mv /usr/bin/sudo /usr/bin/sudo.off")
	x := m.interactive("alice", "dumb", "dast")
	x.answer("Choice: ", menu("Backup & Restore"))
	x.answer("Choice: ", "2")
	x.expect("sudo is not installed")
	x.stop()
	has(t, m.sh("alice", "dast --report"), "sudo, or running DAST as root")
}

// security returns the number of a module in the security menu.
func security(label string) int {
	for i, m := range app.Security {
		if m.Label == label {
			return i + 1
		}
	}
	panic("no module " + label)
}
