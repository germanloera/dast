//go:build vmtest

package vm

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/sshd"
)

// pending returns the ID of the change that waits for an answer.
func (m *machine) pending() string {
	m.t.Helper()
	return strings.TrimSpace(m.sh("root", `sed -n 's/^{"id":"\([0-9a-f]*\)".*/\1/p' /run/dast/trial.json 2>/dev/null || true`))
}

func (m *machine) keep() {
	m.t.Helper()
	m.want(operation.TrialKeep, operation.TrialParams{ID: m.pending()}, operation.Done)
}

func sshPolicies(t *testing.T, m *machine) {
	set := func(kv ...string) sshd.Params {
		p := sshd.Params{Set: map[string]string{}}
		for i := 0; i < len(kv); i += 2 {
			p.Set[kv[i]] = kv[i+1]
		}
		return p
	}
	effective := func(key, want string) {
		t.Helper()
		if got := strings.TrimSpace(m.sh("root", "mkdir -p /run/sshd; sshd -T | sed -n 's/^"+key+" //p' | tr '\\n' ' '")); got != want {
			t.Errorf("%s is %q, want %q", key, got, want)
		}
	}
	byPassword := []string{"-o", "PreferredAuthentications=password,keyboard-interactive"}
	offers := func(method string, want bool) {
		t.Helper()
		out, _ := m.login("bob", byPassword...)
		if !strings.Contains(out, "Permission denied (") || strings.Contains(out, method) != want {
			t.Errorf("server offers %s: want %v: %s", method, want, out)
		}
	}
	// The images allow only keys; an ordinary installation allows passwords.
	m.sh("root", `grep -rl ^PasswordAuthentication /etc/ssh | xargs -r sed -i 's/^PasswordAuthentication .*/PasswordAuthentication yes/'; systemctl try-reload-or-restart ssh; sleep 1`)
	offers("password", true)

	// Without a recorded login with a key, passwords stay. Root's key must not
	// count as proof either once root may not log in.
	m.sh("root", "journalctl -q --rotate; journalctl -q --vacuum-time=1s 2>&1; : > /var/log/auth.log; rm -f /var/log/auth.log.1")
	m.refused(sshd.ChangeID, set(sshd.PasswordAuth, "no"), "only after a login with a key has worked")
	m.refused(sshd.ChangeID, set(sshd.AllowUsers, "bob"), "no administrator could log in")
	if _, ok := m.login("bob"); !ok {
		t.Fatal("bob cannot log in")
	}
	m.refused(sshd.ChangeID, set(sshd.PasswordAuth, "no"), "only after a login with a key has worked")
	if _, ok := m.login("alice"); !ok {
		t.Fatal("alice cannot log in")
	}

	// A session that is open during all changes must survive them.
	open := m.interactive("alice", "xterm", "bash --norc")
	open.send("echo start-$((40+2))\r")
	open.expect("start-42")

	m.want(sshd.ChangeID, set(sshd.PasswordAuth, "no", sshd.RootLogin, "no"), operation.Done)
	offers("password", false)
	offers("keyboard-interactive", false)
	if _, ok := m.login("root"); ok {
		t.Error("root can still log in")
	}
	if _, ok := m.login("alice"); !ok {
		t.Error("alice cannot log in with a key")
	}
	if u := m.sh("root", "systemctl list-units --plain --no-legend 'dast-trial-*'"); !strings.Contains(u, "running") {
		t.Errorf("nothing waits to take the change back: %q", u)
	}
	// While it waits, nothing else may change.
	if o := m.do(sshd.ChangeID, set(sshd.MaxTries, "4")); o.Status != operation.Refused || !strings.Contains(o.Error, "waits for your confirmation") {
		t.Errorf("%+v", o)
	}
	// Nobody answers: shorten the time and the old rules must return.
	m.sh("root", `sed -i 's/"deadline":[0-9]*/"deadline":1/' /run/dast/trial.json; for i in $(seq 20); do [ -e /run/dast/trial.json ] || break; sleep 1; done; [ ! -e /run/dast/trial.json ]; [ ! -e `+sshd.File+` ]`)
	offers("password", true)
	if out, ok := m.login("root"); !ok {
		t.Error("root's login did not return: ", out)
	}
	has(t, m.sh("root", "cat /var/log/dast/dast.log"), "was not confirmed in time and was taken back")

	// Confirmed, it stays.
	m.want(sshd.ChangeID, set(sshd.PasswordAuth, "no", sshd.RootLogin, "no"), operation.Done)
	m.keep()
	m.sh("root", "sleep 2; [ ! -e /run/dast/trial.json ]")
	offers("password", false)
	if u := m.sh("root", "systemctl list-units --all --plain --no-legend 'dast-trial-*'"); u != "" {
		t.Errorf("the watcher is still there: %q", u)
	}

	m.want(sshd.ChangeID, set(sshd.AllowUsers, "alice", sshd.MaxTries, "3", sshd.LoginGrace, "20", sshd.AliveEvery, "30", sshd.IdleTimeout, "1"), operation.Done)
	m.keep()
	effective("allowusers", "alice")
	effective("maxauthtries", "3")
	effective("logingracetime", "20")
	effective("clientaliveinterval", "30")
	if _, ok := m.login("bob"); ok {
		t.Error("bob can still log in")
	}
	// An unfinished login and an idle session are ended.
	start := time.Now()
	m.sh("root", "timeout 60 python3 -c 'import socket; s=socket.create_connection((\"127.0.0.1\",22)); s.sendall(b\"SSH-2.0-x\\r\\n\")\nwhile s.recv(9999): pass'")
	if d := time.Since(start); d < 15*time.Second || d > 45*time.Second {
		t.Errorf("an unfinished login was ended after %s", d)
	}
	idle := m.interactive("alice", "xterm", "bash --norc")
	idle.send("echo idle-$((40+2))\r")
	idle.expect("idle-42")
	for end := time.Now().Add(150 * time.Second); ; time.Sleep(time.Second) {
		idle.mu.Lock()
		eof := idle.eof
		idle.mu.Unlock()
		if eof {
			break
		}
		if time.Now().After(end) {
			t.Error("an idle session was not ended")
			break
		}
	}
	open.send("echo still-$((40+2))\r")
	open.expect("still-42")
	open.stop()

	// Another file wins: undone, and the file is named.
	m.sh("root", "echo 'MaxAuthTries 9' > "+sshd.Dir+"/00-a.conf")
	if o := m.want(sshd.ChangeID, set(sshd.MaxTries, "5"), operation.RolledBack); !strings.Contains(o.Error, "00-a.conf") {
		t.Errorf("%+v", o)
	}
	m.sh("root", "rm "+sshd.Dir+"/00-a.conf; echo 'Bogus yes' > "+sshd.Dir+"/99-bad.conf")
	m.refused(sshd.ChangeID, set(sshd.MaxTries, "5"), "cannot be read")
	m.sh("root", "rm "+sshd.Dir+"/99-bad.conf")
	effective("maxauthtries", "3")

	// The screens, as a person uses them.
	x := m.interactive("alice", "xterm", "dast --text")
	x.answer("Choice: ", menu("Security & SSH"))
	x.answer("Choice: ", fmt.Sprint(security("SSH Server")))
	x.answer("[sudo] password for alice: ", password)
	x.expect("Attempts per connection")
	x.answer("Choice: ", "5")
	x.answer("Attempts per connection [3]: ", "4")
	x.page("return by themselves after 5 minutes")
	x.page("Type yes to continue")
	x.send("yes\r")
	x.page("please confirm")
	x.page("Press Enter to go back: ")
	x.send("\r")
	x.expect("Can you still log in?")
	x.answer("Choice: ", "1")
	x.expect("none since the change")
	if _, ok := m.login("alice"); !ok {
		t.Error("alice cannot log in")
	}
	x.answer("Choice: ", "1")
	x.expect("alice from ")
	x.stop() // the person has to come back
	x = m.interactive("alice", "xterm", "dast --text")
	x.expect("Can you still log in?")
	x.answer("Choice: ", "2")
	x.answer("[sudo] password for alice: ", password)
	x.expect("The change stays in place.")
	x.stop()
	effective("maxauthtries", "4")

	m.want(sshd.ChangeID, sshd.Params{Reset: true}, operation.Done)
	m.keep()
	offers("password", true)
	if _, ok := m.login("bob"); !ok {
		t.Error("bob cannot log in after the reset")
	}
	m.sh("root", "[ ! -e "+sshd.File+" ]")
}
