//go:build vmtest

package vm

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// pair is a machine that runs DAST and another one that is the server. They
// reach each other through the ports that QEMU forwards on this host.
type pair struct {
	t            *testing.T
	here, server *machine
}

// gateway is this host, seen from inside a machine.
const gateway = "10.0.2.2"

// TestTransfers copies files between two machines, in both directions.
func TestTransfers(t *testing.T) {
	bin, err := filepath.Abs("../../build/dast-linux-amd64")
	if err != nil {
		t.Fatal(err)
	}
	ms := make([]*machine, len(images))
	var wg sync.WaitGroup
	for i, img := range images {
		wg.Go(func() { ms[i] = boot(t, img) })
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	for _, m := range ms {
		m.copy(bin, "/usr/local/bin/dast", "755")
		m.allowPasswords()
	}
	for i, m := range ms {
		peer := ms[1-i]
		t.Run("from "+images[i].name, func(t *testing.T) {
			with := func(t *testing.T) pair {
				a, b := *m, *peer
				a.t, b.t = t, t
				return pair{t, &a, &b}
			}
			with(t).prepare()
			for _, s := range []struct {
				name string
				run  func(pair)
			}{
				{"key deployment", pair.deploy}, {"basics", pair.basics}, {"dry run", pair.dry}, {"existing files", pair.existing}, {"several servers", pair.several},
				{"lost connection", pair.lost}, {"killed", pair.killed}, {"changed identity", pair.identity}, {"limits", pair.limits}, {"only SFTP", pair.jail},
				{"only SCP", pair.old}, {"full screen", pair.screen}, {"secrets", pair.secrets},
			} {
				t.Run(s.name, func(t *testing.T) { s.run(with(t)) })
			}
		})
	}
}

// prepare makes keys and files, and takes the clients of OpenSSH away.
func (p pair) prepare() {
	p.here.copy(p.here.key, "/home/alice/id_test", "600")
	p.here.sh("root", `cd /home/alice; mkdir -p -m 700 .ssh; mkdir -p .config/dast; mv id_test .ssh/; chown -R alice: .ssh .config
mkdir /root/away; mv /usr/bin/scp /usr/bin/sftp /root/away/`)
	p.here.sh("alice", `mkdir -p up/src/deep/er many big; cd up/src
printf hello > a.txt; : > empty; printf x > "it's \"odd\" \$(touch pwned) \\ ünï -rf *"; printf y > ./-rf; ln -s /etc/passwd link
printf run > deep/er/run.sh; chmod 750 deep/er/run.sh; touch -d '2020-02-02 02:02:02' deep/er/run.sh`)
	p.book()
	// The other machine only knows the key of its own.
	pub := p.here.sh("root", "ssh-keygen -y -f /home/alice/.ssh/id_test")
	p.server.sh("root", `for u in alice bob; do echo "`+strings.TrimSpace(pub)+`" >> /home/$u/.ssh/authorized_keys; done`)
}

// book writes the list of servers: this machine and the other one.
func (p pair) book() {
	line := `{"alias": "%s", "host": "%s", "port": %s, "user": "%s", "key": "/home/alice/.ssh/id_test"}`
	p.here.sh("alice", "printf '%s' '"+`{"version": 1, "servers": [`+strings.Join([]string{fmt.Sprintf(line, "here", "127.0.0.1", "22", "alice"),
		fmt.Sprintf(line, "peer", gateway, p.server.port, "alice"), fmt.Sprintf(line, "peer bob", gateway, p.server.port, "bob")}, ",")+"]}' > .config/dast/servers.json; chmod 600 .config/dast/servers.json")
}

// dast types lines into the text interface and returns what it shows.
func (p pair) dast(option string, lines ...string) string {
	p.t.Helper()
	in := strings.Join(append(append([]string{menu("SCP - Secure Copy")}, lines...), "0", "0"), `\n`) + `\n`
	return p.here.sh("alice", "printf '"+in+"' | dast --text "+option)
}

// sums lists checksums and names below a directory.
func sums(m *machine, dir string) string {
	m.t.Helper()
	return m.sh("root", "cd "+dir+" && find . -type f -print0 | sort -z | xargs -0 sha256sum; find . -type d | sort")
}

// usual answers how to copy a single source: all defaults.
var usual = []string{"", "", "", "", "", ""}

// list joins answers.
func list(parts ...any) (out []string) {
	for _, x := range parts {
		switch x := x.(type) {
		case string:
			out = append(out, x)
		case []string:
			out = append(out, x...)
		}
	}
	return out
}

// clean removes what was copied and makes the line fast again.
func (p pair) clean() {
	p.server.sh("root", `rm -rf /home/alice/in /home/bob/in
tc qdisc del dev "$(ip -o route get 1.1.1.1 | grep -o 'dev [^ ]*' | cut -d' ' -f2)" root 2>/dev/null || true`)
	p.here.sh("root", "rm -rf /home/alice/back /home/alice/in")
}

// slow delays all answers of the server, so that a copy can be interrupted.
// QEMU's network allows 64 KiB on the way, so 1 ms means at most 64 MiB/s.
func (p pair) slow() {
	p.server.sh("root", `tc qdisc replace dev "$(ip -o route get 1.1.1.1 | grep -o 'dev [^ ]*' | cut -d' ' -f2)" root netem delay 1ms`)
}

func (p pair) deploy() {
	p.here.sh("alice", "ssh-keygen -q -t ed25519 -N '' -C new-key -f .ssh/id_new")
	before := p.server.sh("root", "cat /home/bob/.ssh/authorized_keys")
	x := p.here.dialog("Servers")
	x.answer("Choice: ", "5") // peer bob
	x.expect("Deploy SSH Public Key")
	x.answer("Choice: ", "3")
	x.expect("Which key shall open")
	x.answer("Choice: ", "1") // id_new
	x.page("First contact with this server")
	x.page("Trust this server now?")
	x.send("yes\r")
	x.expect("How do you log in")
	x.answer("Choice: ", "2")
	x.answer("Password (not shown): ", password)
	x.page("Install the key now?")
	x.send("yes\r")
	x.page("a new connection with only this key works")
	x.stop()
	if got := p.server.sh("root", "cat /home/bob/.ssh/authorized_keys"); !strings.HasPrefix(got, before) || !strings.Contains(got[len(before):], "new-key") {
		p.t.Errorf("%q, before %q", got, before)
	}
	if out := p.here.sh("alice", "ssh -i .ssh/id_new -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -p "+p.server.port+" bob@"+gateway+" id -un"); out != "bob\n" {
		p.t.Errorf("%q", out)
	}
	p.here.sh("alice", "rm .ssh/id_new*")
	p.book() // the profile names the new key now
}

func (p pair) basics() {
	p.here.sh("alice", `for d in 1 2 3 4 5 6 7 8 9 10; do mkdir many/$d; for f in $(seq 200); do echo "$d $f" > many/$d/$f; done; done
head -c 1000000000 /dev/urandom > big/big`)
	out := p.dast("", list("1", "g", "up", "m 2", "d", "2", "", usual, "1", "g", "in/new", "yes", "")...)
	has(p.t, out, "this directory will be created", "symbolic link", "Done", "all files are identical")
	if a, b := sums(p.here, "/home/alice/up/src"), sums(p.server, "/home/alice/in/new/src"); a != b {
		p.t.Errorf("%s\nwant %s", b, a)
	}
	// The bit for programs was not asked for, and no name was run as a command.
	if out := p.server.sh("root", "ls -A /home/alice/in/new; stat -c '%a %U' /home/alice/in/new/src/deep/er/run.sh; find / -xdev -name pwned"); out != "src\n640 alice\n" {
		p.t.Errorf("%q", out)
	}
	for _, dir := range []string{"many", "big"} {
		start := time.Now()
		n := map[string]string{"big": "m 2", "many": "m 3"}[dir] // the home directory has big, many, up
		out = p.dast("", list("1", n, "d", "2", "", usual, "1", "g", "in", "d", "yes", "")...)
		has(p.t, out, "Done", "all files are identical")
		p.t.Logf("upload of %s: %s", dir, time.Since(start).Round(time.Millisecond))
		if a, b := sums(p.here, "/home/alice/"+dir), sums(p.server, "/home/alice/in/"+dir); a != b {
			p.t.Errorf("%s differs", dir)
		}
	}
	// Back again, with permissions and dates.
	start := time.Now()
	out = p.dast("", list("2", "2", "", "1", "g", "in", "m 2 3 4", "d", "g", "back", "", "", "yes", "yes", "", "yes", "")...)
	has(p.t, out, "Download to", "Done", "all files are identical")
	p.t.Logf("download of everything: %s", time.Since(start).Round(time.Millisecond))
	for local, dir := range map[string]string{"back/big": "big", "back/many": "many", "back/new/src": "up/src"} {
		if a, b := sums(p.here, "/home/alice/"+dir), sums(p.here, "/home/alice/"+local); a != b {
			p.t.Errorf("%s differs", local)
		}
	}
	if a, b := p.server.sh("root", "cd /home/alice/in; stat -c '%a %Y' big/big new many/7"), p.here.sh("root", "cd /home/alice/back; stat -c '%a %Y' big/big new many/7"); a != b {
		p.t.Errorf("attributes %q, want %q", b, a)
	}
	// And up, with a new name.
	out = p.dast("", list("1", "g", "up", "m 2", "d", "2", "", "", "", "yes", "yes", "", "kept", "1", "g", "in", "d", "yes", "")...)
	has(p.t, out, "permissions and dates are kept", "Done")
	if a, b := p.here.sh("root", "stat -c '%a %Y' /home/alice/up/src/deep/er/run.sh"), p.server.sh("root", "stat -c '%a %Y' /home/alice/in/kept/deep/er/run.sh"); a != b || !strings.HasPrefix(a, "750 ") {
		p.t.Errorf("attributes %q, want %q", b, a)
	}
	p.clean()
}

func (p pair) dry() {
	p.here.mark()
	p.server.mark()
	out := p.dast("--dry-run", list("1", "g", "up", "m 2", "d", "2", "", usual, "1", "g", "in/new", "")...)
	has(p.t, out, "Dry run - this would happen", "Upload to")
	for _, m := range []*machine{p.here, p.server} {
		if c := m.changed(); c != "" {
			p.t.Errorf("a dry run changed %s", c)
		}
	}
	p.server.sh("alice", "[ ! -e in ]")
}

func (p pair) existing() {
	p.server.sh("alice", "mkdir -p in; printf old > in/a.txt; chmod 600 in/a.txt")
	send := func(how string) string {
		return p.dast("", list("1", "g", "up/src/a.txt", "d", "2", "", how, "", "", "", "", "", "1", "g", "in", "d", "yes", "")...)
	}
	has(p.t, send(""), "Nothing to do", "Left alone")
	has(p.t, send("keep old"), "Replaced, old version kept", "Done")
	if out := p.server.sh("alice", "cd in; cat a.txt; echo; cat a.txt.*.dast-old; echo; stat -c %a a.txt; ls -A | wc -l"); out != "hello\nold\n600\n2\n" {
		p.t.Errorf("%q", out)
	}
	p.server.sh("alice", "cd in; rm *.dast-old; printf other > a.txt")
	has(p.t, send("replace"), "REPLACED", "Done")
	if out := p.server.sh("alice", "cd in; cat a.txt; echo; ls -A | wc -l"); out != "hello\n1\n" {
		p.t.Errorf("%q", out)
	}
	p.clean()
}

func (p pair) several() {
	out := p.dast("", list("1", "g", "up", "m 2", "d", "1 2", "", usual, "yes", "1", "1", "in/both", "yes", "")...)
	has(p.t, out, "First contact", "the same as for the server before", "Done")
	if strings.Count(out, "all files are identical") != 2 {
		p.t.Errorf("%s", out)
	}
	want := sums(p.here, "/home/alice/up/src")
	for _, m := range []*machine{p.here, p.server} {
		if got := sums(m, "/home/alice/in/both/src"); got != want {
			p.t.Errorf("%s", got)
		}
	}
	// From both, into one directory for each.
	out = p.dast("", list("2", "1 2", "", "1", "1", "g", "in/both", "m 2", "d", "g", "back", usual, "yes", "")...)
	has(p.t, out, "Done")
	if got := p.here.sh("alice", "ls back"); got != "here\npeer\n" {
		p.t.Errorf("%q", got)
	}
	for _, d := range []string{"here", "peer"} {
		if got := sums(p.here, "/home/alice/back/"+d+"/src"); got != want {
			p.t.Errorf("%s", got)
		}
	}
	// One is switched off: go on without it.
	p.clean()
	p.off()
	out = p.dast("", list("1", "g", "up", "m 2", "d", "1 2", "", usual, "1", "", "1", "d", "yes", "")...)
	p.on()
	has(p.t, out, "is not connected", "Done")
	if got := sums(p.here, "/home/alice/src"); got != want {
		p.t.Errorf("%s", got)
	}
	p.here.sh("root", "rm -rf /home/alice/src")
}

// off ends the SSH server and all connections of its users, on starts it.
// The harness has a server of its own and stays. It needs the directory that
// is removed together with the service.
func (p pair) off() {
	p.server.sh("root", "systemctl stop ssh.socket 2>/dev/null || true; systemctl stop ssh; mkdir -p /run/sshd; pkill -KILL -f 'sshd-session: (alice|bob)' || true")
}

func (p pair) on() {
	p.server.sh("root", "if systemctl is-enabled -q ssh.socket 2>/dev/null; then systemctl start ssh.socket; else systemctl start ssh; fi")
}

// large starts the upload of the large file and waits until a good part of it
// has arrived.
func (p pair) large() *terminal {
	p.t.Helper()
	p.slow()
	x := p.here.interactive("alice", "dumb", "dast --text")
	x.answer("Choice: ", menu("SCP - Secure Copy"))
	x.expect("Continue or retry")
	x.answer("Choice: ", "1")
	x.answer("0 back: ", "g")
	x.answer("Path", "big")
	x.answer("0 back: ", "m 2")
	x.answer("0 back: ", "d")
	x.answer("0 to cancel: ", "2")
	x.answer("0 to cancel: ", "")
	for _, s := range []string{"Existing files (", "Check with SHA-256 (", "Keep permissions (", "Keep dates (", "Protocol (", "New name ["} {
		x.answer(s, "")
	}
	x.expect("How do you log in")
	x.answer("Choice: ", "1")
	x.answer("0 back: ", "g")
	x.answer("Path", "in")
	x.page("Copy now?")
	x.send("yes\r")
	out := ""
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		out, _ = p.server.try("root", "[ $(stat -c %s /home/alice/in/.dast-*.part) -gt 60000000 ] && echo enough")
		if strings.TrimSpace(out) == "enough" {
			return x
		}
	}
	p.t.Fatalf("nothing arrives: %s", out)
	return nil
}

// unfinished checks that only a private part is there.
func (p pair) unfinished() {
	p.t.Helper()
	if out := p.server.sh("root", `cd /home/alice/in; ls -A | sed 's/[0-9a-f]\{24\}/X/'; stat -c '%a %U' .dast-*`); out != ".dast-X.part\n600 alice\n" {
		p.t.Fatalf("%q", out)
	}
}

func (p pair) finished() {
	p.t.Helper()
	if a, b := sums(p.here, "/home/alice/big"), sums(p.server, "/home/alice/in"); a != b {
		p.t.Errorf("%s, want %s", b, a)
	}
	p.clean()
}

// goOn continues the only unfinished transfer.
func (p pair) goOn() {
	p.t.Helper()
	inode := p.server.sh("root", "stat -c %i /home/alice/in/.dast-*")
	out := p.dast("", "3", "1", "1", "yes", "")
	has(p.t, out, "1 unfinished", "Done", "all files are identical", "0 unfinished")
	if got := p.server.sh("root", "stat -c %i /home/alice/in/big"); got != inode {
		p.t.Error("the part was not continued")
	}
	p.finished()
}

// patient waits longer than expect does.
func (p pair) patient(x *terminal, s string) {
	p.t.Helper()
	for end := time.Now().Add(4 * time.Minute); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		x.mu.Lock()
		found := strings.Contains(x.buf.String()[x.pos:], s)
		x.mu.Unlock()
		if found {
			break
		}
	}
	x.expect(s)
}

func (p pair) lost() {
	// A short break: DAST connects again by itself.
	x := p.large()
	p.off()
	time.Sleep(3 * time.Second)
	p.on()
	p.patient(x, "all files are identical")
	x.stop()
	p.finished()
	// A long one: what is there can be continued.
	x = p.large()
	p.off()
	p.patient(x, "NOT everything was copied")
	x.page("the connection was lost")
	x.stop()
	p.unfinished()
	p.on()
	p.goOn()
}

func (p pair) killed() {
	x := p.large()
	p.here.sh("root", "pkill -KILL -x dast")
	x.expect("EXIT=137")
	time.Sleep(time.Second)
	p.unfinished()
	p.goOn()
	// Ctrl-C ends the transfer, but not DAST.
	x = p.large()
	x.send("\x03")
	x.expect("files are incomplete")
	x.answer("Choice: ", "2")
	x.page("NOT everything was copied")
	x.stop()
	if out := p.server.sh("root", "ls -A /home/alice/in"); out != "" {
		p.t.Errorf("left %q", out)
	}
	p.clean()
	p.forget()
}

// forget removes the history, so that the next scenario finds only its own.
func (p pair) forget() { p.here.sh("alice", "rm -rf .local/state/dast/transfers") }

func (p pair) identity() {
	x := p.large()
	p.off()
	p.server.sh("root", "mkdir /root/hostkeys; mv /etc/ssh/ssh_host_* /root/hostkeys/; ssh-keygen -A >/dev/null")
	p.on()
	p.patient(x, "NOT everything was copied")
	x.page("the identity of the server is not confirmed")
	x.stop()
	p.unfinished()
	out := p.dast("", "3", "1", "no")
	has(p.t, out, "WARNING: the identity of this server has changed")
	p.off()
	p.server.sh("root", "rm /etc/ssh/ssh_host_*; mv /root/hostkeys/* /etc/ssh/; rmdir /root/hostkeys")
	p.on()
	p.goOn()
}

func (p pair) limits() {
	p.server.sh("root", "mkdir -p /srv/small; mount -t tmpfs -o size=50m,mode=777 none /srv/small")
	up := func(target ...string) string {
		return p.dast("", list("1", "g", "big", "m 2", "d", "2", "", usual, "1", "g", target)...)
	}
	has(p.t, up("/srv/small", "d", ""), "not enough space")
	has(p.t, up("/root/x", ""), "Not possible", "/root/x")
	has(p.t, up("/srv/new", ""), "you may not create files in /srv")
	// The disk fills up between the plan and the copy.
	p.here.sh("alice", "mkdir -p mid; head -c 30000000 /dev/urandom > mid/mid")
	x := p.here.interactive("alice", "dumb", "dast --text")
	for _, l := range list(menu("SCP - Secure Copy"), "1", "g", "mid/mid", "d", "2", "", usual, "1", "g", "/srv/small", "d") {
		x.send(l + "\r")
		time.Sleep(500 * time.Millisecond)
	}
	x.page("Copy now?")
	p.server.sh("root", "head -c 40000000 /dev/zero > /srv/small/fill")
	x.send("yes\r")
	x.page("NOT everything was copied")
	x.stop()
	if out := p.server.sh("root", "ls -A /srv/small"); out != "fill\n" {
		p.t.Errorf("%q", out)
	}
	p.server.sh("root", "umount /srv/small; rmdir /srv/small")
	p.here.sh("root", "rm -rf /home/alice/mid")
	p.forget()
}

// serve changes the settings of the SSH server for a while.
func (p pair) serve(script string) (undo func()) {
	p.server.sh("root", "cp -p /etc/ssh/sshd_config /root/sshd_config; "+script+"; sshd -t")
	p.off()
	p.on()
	return func() {
		p.server.sh("root", "mv /root/sshd_config /etc/ssh/sshd_config")
		p.off()
		p.on()
	}
}

// jail is a server that offers nothing but SFTP in a closed directory.
func (p pair) jail() {
	undo := p.serve(`mkdir -p /srv/jail/in; chown bob: /srv/jail/in
printf 'Match User bob\n ChrootDirectory /srv/jail\n ForceCommand internal-sftp\n' >> /etc/ssh/sshd_config`)
	out := p.dast("", list("1", "g", "up", "m 2", "d", "3", "", usual, "1", "g", "/in", "d", "yes", "")...)
	has(p.t, out, "Done", "all files are identical")
	want := sums(p.here, "/home/alice/up/src")
	if got := sums(p.server, "/srv/jail/in/src"); got != want {
		p.t.Errorf("%s\nwant %s", got, want)
	}
	out = p.dast("", list("2", "3", "", "1", "g", "/in", "m 2", "d", "g", "back", usual, "yes", "")...)
	has(p.t, out, "Done", "all files are identical")
	if got := sums(p.here, "/home/alice/back/src"); got != want {
		p.t.Errorf("%s\nwant %s", got, want)
	}
	out = p.dast("", list("1", "g", "up", "m 2", "d", "3", "", "", "", "", "", "SCP", "", "1", "")...)
	has(p.t, out, "this server runs no commands, so SCP is not possible")
	undo()
	p.server.sh("root", "rm -rf /srv/jail")
	p.clean()
}

// old is a server without SFTP.
func (p pair) old() {
	undo := p.serve(`sed -i 's/^Subsystem/#Subsystem/' /etc/ssh/sshd_config`)
	out := p.dast("", list("1", "g", "up", "m 2", "d", "2", "", usual, "1", "1", "g", "in", "yes", "")...)
	has(p.t, out, "The server does not offer SFTP", "SCP", "Done", "all files are identical")
	want := sums(p.here, "/home/alice/up/src")
	if got := sums(p.server, "/home/alice/in/src"); got != want {
		p.t.Errorf("%s\nwant %s", got, want)
	}
	out = p.dast("", list("2", "2", "", "1", "1", "g", "in", "m 2", "d", "g", "back", usual, "yes", "")...)
	has(p.t, out, "Done", "all files are identical")
	if got := sums(p.here, "/home/alice/back/src"); got != want {
		p.t.Errorf("%s\nwant %s", got, want)
	}
	start := time.Now()
	out = p.dast("", list("1", "g", "big", "m 2", "d", "2", "", usual, "1", "1", "g", "in", "d", "yes", "")...)
	has(p.t, out, "Done", "all files are identical")
	p.t.Logf("upload of big with SCP: %s", time.Since(start).Round(time.Millisecond))
	undo()
	p.clean()
}

func (p pair) screen() {
	p.slow()
	x := p.here.interactive("alice", "xterm", "dast")
	x.see("SCP - Secure Copy")
	x.send(menu("SCP - Secure Copy"))
	x.see("Continue or retry")
	x.send("1")
	x.see("[ ] big/")
	x.send("\x1b[B")
	x.send(" ")
	x.see("[x] big/")
	x.send("d")
	x.see("[ ] peer ")
	x.send("\x1b[B")
	x.send(" ")
	x.see("[x] peer ")
	x.send("\r")
	x.see("Check with SHA-256")
	for range 6 {
		x.send("\t")
	}
	x.send("\r")
	x.see("How do you log in")
	x.send("1")
	x.see("into which directory")
	x.send("d")
	x.see("Please confirm")
	x.send("\t")
	x.send("\r")
	x.see("Time left")
	x.send("c")
	x.see("Press c again")
	x.send("c")
	x.see("files are incomplete")
	x.send("2")
	x.see("NOT everything")
	x.send("\x1b")
	x.see("Continue or retry")
	x.send("\x03")
	x.expect("EXIT=0")
	if out := p.server.sh("root", "find /home/alice/big /home/alice -maxdepth 1 -name '.dast-*' -o -path '/home/alice/big/*'"); out != "" {
		p.t.Errorf("left %q", out)
	}
	p.server.sh("root", "rm -rf /home/alice/big")
	p.clean()
}

// secrets looks for what must not be written down, and puts back what the
// other direction needs.
func (p pair) secrets() {
	out := p.here.sh("root", `cd /home/alice; stat -c '%a %U' .local/state/dast/transfers; stat -c '%a %U' .local/state/dast/transfers/* | sort -u
grep -rlF --exclude=authorized_keys -e '`+password+`' -e 'PRIVATE KEY' . || true; grep -q '"category":"transfer"' .local/state/dast/dast.log && echo logged`)
	if out != "700 alice\n600 alice\n./.ssh/id_test\nlogged\n" {
		p.t.Errorf("%q", out)
	}
	p.here.sh("root", "mv /root/away/* /usr/bin/; rmdir /root/away; cd /home/alice; rm -rf up many big .config/dast")
}
