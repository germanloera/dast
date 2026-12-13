//go:build vmtest

package vm

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// monitor sends one command to QEMU and returns its answer.
func (m *machine) monitor(command string, args map[string]any) string {
	m.t.Helper()
	c, err := net.Dial("unix", m.qmp)
	if err != nil {
		m.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Minute)) // a snapshot takes a while
	in := bufio.NewReader(c)
	if _, err := in.ReadString('\n'); err != nil { // greeting
		m.t.Fatal(err)
	}
	last := ""
	for _, r := range []map[string]any{{"execute": "qmp_capabilities"}, {"execute": command, "arguments": args}} {
		b, _ := json.Marshal(r)
		if _, err := c.Write(append(b, '\n')); err != nil {
			m.t.Fatal(err)
		}
		for {
			l, err := in.ReadString('\n')
			if err != nil {
				m.t.Fatalf("%s: %v", command, err)
			}
			if strings.Contains(l, `"error"`) {
				m.t.Fatalf("%s %v: %s", command, args, l)
			}
			if last = l; strings.Contains(l, `"return"`) {
				break // anything else is an event
			}
		}
	}
	return last
}

// snapshot keeps the running machine; rewind returns to it.
func (m *machine) snapshot(name string) {
	m.t.Helper()
	m.sh("root", "sync")
	m.human("savevm " + name)
}

func (m *machine) human(line string) {
	m.t.Helper()
	if out := m.monitor("human-monitor-command", map[string]any{"command-line": line}); !strings.Contains(out, `"return": ""`) {
		m.t.Fatalf("%s: %s", line, out)
	}
}

func (m *machine) rewind(name string) {
	m.t.Helper()
	m.human("loadvm " + name)
	m.reachable()
	m.sh("root", fmt.Sprintf("date -s @%d >/dev/null", time.Now().Unix()))
}

// reachable waits until the machine answers.
func (m *machine) reachable() {
	m.t.Helper()
	for end := time.Now().Add(4 * time.Minute); ; time.Sleep(2 * time.Second) {
		if out, err := m.try("root", "echo here"); err == nil && strings.Contains(out, "here") {
			return
		} else if time.Now().After(end) {
			m.t.Fatalf("the machine does not answer: %v %s", err, out)
		}
	}
}

// keys presses keys one after another; "ctrl-alt-f3" are three at once.
func (m *machine) keys(list ...string) {
	m.t.Helper()
	for _, k := range list {
		var l []map[string]string
		for _, n := range strings.Split(k, "-") {
			l = append(l, map[string]string{"type": "qcode", "data": n})
		}
		m.monitor("send-key", map[string]any{"keys": l})
		time.Sleep(120 * time.Millisecond) // a key stays pressed for a moment
	}
}

func (m *machine) typed(s string) {
	m.t.Helper()
	for _, c := range s {
		k, ok := map[rune]string{'-': "minus", ' ': "spc", '.': "dot", '/': "slash", '\n': "ret"}[c]
		if !ok {
			k = string(c)
		}
		m.keys(k)
	}
}

// picture stores what the screen shows, to be looked at by a person.
func (m *machine) picture(name string) {
	m.t.Helper()
	dir, err := filepath.Abs("../../build/desktops")
	if err != nil {
		m.t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		m.t.Fatal(err)
	}
	p := filepath.Join(dir, name+".png")
	m.monitor("screendump", map[string]any{"filename": p, "format": "png"})
	m.t.Logf("picture: %s", p)
}

// debCache serves packages from the cache of the test, so that repeated
// installations do not load the mirrors of the distributions. Only package
// files are kept; APT checks them against its signed lists as always.
func debCache(t *testing.T) string {
	home, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, "dast-test", "packages")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	locks := map[string]*sync.Mutex{}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Scheme != "http" {
			http.Error(w, "only for packages", http.StatusForbidden)
			return
		}
		if !strings.HasSuffix(r.URL.Path, ".deb") {
			forward(w, r)
			return
		}
		p := filepath.Join(dir, url.PathEscape(r.URL.Host+r.URL.Path))
		mu.Lock()
		if locks[p] == nil {
			locks[p] = &sync.Mutex{}
		}
		one := locks[p]
		mu.Unlock()
		one.Lock()
		if _, err := os.Stat(p); err != nil {
			if err := keep(p, r.URL.String()); err != nil {
				one.Unlock()
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
		}
		one.Unlock()
		http.ServeFile(w, r, p)
	})}
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return "http://10.0.2.2:" + port // the host, as the machine sees it
}

func keep(p, from string) error {
	f, err := os.CreateTemp(filepath.Dir(p), "download-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := get(from, f); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), p)
}

func forward(w http.ResponseWriter, r *http.Request) {
	q, err := http.NewRequestWithContext(r.Context(), http.MethodGet, r.URL.String(), nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	for _, k := range []string{"If-Modified-Since", "Range", "If-Range"} {
		if v := r.Header.Get(k); v != "" {
			q.Header.Set(k, v)
		}
	}
	a, err := http.DefaultClient.Do(q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer a.Body.Close()
	for _, k := range []string{"Content-Type", "Content-Length", "Last-Modified", "Content-Range"} {
		if v := a.Header.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.WriteHeader(a.StatusCode)
	_, _ = io.Copy(w, a.Body)
}
