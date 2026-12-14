// Package logging writes DAST's own logs as JSON lines, with secrets removed.
package logging

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Categories used by DAST itself.
const (
	System    = "system"
	Backup    = "backup"
	Security  = "security"
	Operation = "operation"
	Settings  = "settings"
	Transfer  = "transfer"
)

const rotateAt = 5 << 20

const redacted = "[REDACTED]"

// SecretNames matches names of settings that hold a secret. Backups and the
// messages of other programs are searched for them too.
const SecretNames = `(?:passw(?:or)?d|passphrase|secret|token|psk|(?:pre[-_]?shared|private|secret|access|api|auth|encryption|signing|session|master|shared)[-_]?key(?:[-_]?base)?|wep[-_]?key[-_]?[0-9]*)(?:[-_]?(?:hash(?:ed)?|base64|value))?`

// KnownTokens matches tokens and keys that show by their form what they are.
var KnownTokens = regexp.MustCompile(`\b(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AGE-SECRET-KEY-1[A-Z0-9]{20,})`)

var (
	secretKey = regexp.MustCompile(`(?i)(pass(word|wd|phrase)?|secret|token|psk|credential|private[_-]?key|api[_-]?key|authorization|hash)$`)
	patterns  = []struct {
		re   *regexp.Regexp
		with string
	}{
		{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`), redacted},
		{regexp.MustCompile(`(?i)\b((?:[a-z0-9]+[_-])*(?:password|passwd|passphrase|secret|token|psk|api[_-]?key))(["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)`), "${1}${2}" + redacted},
		{regexp.MustCompile(`(?i)\b(authorization:\s*\w+|bearer)\s+[A-Za-z0-9._~+/=-]{8,}`), "${1} " + redacted},
		{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@]+:)[^\s/@]+@`), "${1}" + redacted + "@"},
		{regexp.MustCompile(`\$(?:1|2[aby]|5|6|7|y|gy)\$[^\s:]+`), redacted}, // crypt(3) hashes
	}
)

// Redact removes anything that looks like a secret from s.
func Redact(s string) string {
	for _, p := range patterns {
		s = p.re.ReplaceAllString(s, p.with)
	}
	return s
}

func redactAttr(_ []string, a slog.Attr) slog.Attr {
	if secretKey.MatchString(a.Key) {
		return slog.String(a.Key, redacted)
	}
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, Redact(v.String()))
	case slog.KindAny:
		switch x := v.Any().(type) {
		case error:
			return slog.String(a.Key, Redact(x.Error()))
		case []string:
			out := make([]string, len(x))
			for i := range x {
				out[i] = Redact(x[i])
			}
			return slog.Any(a.Key, out)
		case *slog.Source, time.Time, slog.Level:
			return a
		default:
			// Unknown types are flattened so that nothing escapes redaction.
			return slog.String(a.Key, Redact(fmt.Sprintf("%+v", x)))
		}
	}
	return a
}

// NewHandler returns a redacting JSON handler writing to w.
func NewHandler(w io.Writer, level slog.Level) slog.Handler {
	return slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level, ReplaceAttr: redactAttr})
}

// Open appends to a log file, creating it with mode 0600. The previous log is
// kept as "<name>.1" once the file has grown past 5 MiB.
func Open(host string, level slog.Level) (*slog.Logger, io.Closer, error) {
	if err := os.MkdirAll(filepath.Dir(host), 0o700); err != nil {
		return nil, nil, err
	}
	// /var/log is writable for a system group on some distributions, so make
	// sure the directory is really ours and not a planted link.
	if st, err := os.Lstat(filepath.Dir(host)); err != nil {
		return nil, nil, err
	} else if sys, ok := st.Sys().(*syscall.Stat_t); !ok || !st.IsDir() || int(sys.Uid) != os.Geteuid() {
		return nil, nil, fmt.Errorf("refusing to log to %s: the directory belongs to another user or is a link", filepath.Dir(host))
	}
	if st, err := os.Lstat(host); err == nil && st.Mode().IsRegular() && st.Size() > rotateAt {
		if err := os.Rename(host, host+".1"); err != nil {
			return nil, nil, err
		}
	}
	h, err := os.OpenFile(host, os.O_WRONLY|os.O_APPEND|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return slog.New(NewHandler(h, level)), h, nil
}

// Discard returns a logger that drops everything.
func Discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

// ParseLevel converts a settings value to a level.
func ParseLevel(s string) slog.Level {
	var l slog.Level
	if l.UnmarshalText([]byte(s)) != nil {
		return slog.LevelInfo
	}
	return l
}

// Entry is one parsed log line.
type Entry struct {
	Time     time.Time
	Level    string
	Message  string
	Category string
	Fields   map[string]any
}

// Detail formats the remaining fields as sorted key=value pairs.
func (e Entry) Detail() string {
	keys := make([]string, 0, len(e.Fields))
	for k := range e.Fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%v", k, e.Fields[k])
	}
	return strings.Join(parts, " ")
}

// Filter selects entries. Empty fields match everything.
type Filter struct {
	Category string
	Level    string // minimum level
	Text     string
	Max      int // newest entries to keep, 0 for all
}

// Read returns matching entries of a log and its rotated predecessor, oldest
// first. Damaged lines are counted, not hidden.
func Read(host string, f Filter) (entries []Entry, damaged int, err error) {
	var data []byte
	found := false
	for _, p := range []string{host + ".1", host} {
		b, e := os.ReadFile(p)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, 0, e
		}
		found = true
		data = append(data, b...)
	}
	if !found {
		return nil, 0, os.ErrNotExist
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(nil, 4<<20)
	want := strings.ToLower(f.Text)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := map[string]any{}
		if json.Unmarshal([]byte(line), &m) != nil {
			damaged++
			continue
		}
		e := Entry{Fields: m}
		if s, ok := m["time"].(string); ok {
			e.Time, _ = time.Parse(time.RFC3339Nano, s)
		}
		e.Level, _ = m["level"].(string)
		e.Message, _ = m["msg"].(string)
		e.Category, _ = m["category"].(string)
		for _, k := range []string{"time", "level", "msg", "category"} {
			delete(m, k)
		}
		if f.Category != "" && e.Category != f.Category ||
			f.Level != "" && ParseLevel(e.Level) < ParseLevel(f.Level) ||
			want != "" && !strings.Contains(strings.ToLower(line), want) {
			continue
		}
		entries = append(entries, e)
	}
	if f.Max > 0 && len(entries) > f.Max {
		entries = entries[len(entries)-f.Max:]
	}
	return entries, damaged, sc.Err()
}
