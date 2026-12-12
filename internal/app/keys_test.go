package app_test

import (
	"bytes"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/logging"
)

func security(label string) string {
	for i, m := range app.Security {
		if m.Label == label {
			return strconv.Itoa(i + 1)
		}
	}
	panic("no module " + label)
}

func TestKeysInTextMode(t *testing.T) {
	const pass = "open sesame 7"
	for _, dry := range []bool{true, false} {
		lines := []string{menu("Security & SSH"), security("SSH Keys"), "1", "", "", "ana", "short", pass, "different 1", "", pass, pass}
		if dry {
			lines = append(lines, "")
		} else {
			lines = append(lines, "yes", "", // created
				"4", "3", "yes", // allow it here
				"3", "2", "no", "0", // see it, do not remove it
				"4", "6", "DELETE something", // wrong phrase
				"4", "1", "")
		}
		a, out := newText(t, dry, append(lines, "0", "0", "0")...)
		a.Home, a.User = "/home/ana", "ana"
		os.MkdirAll(a.Host.FS.Host(a.Home), 0o755)
		var log bytes.Buffer
		a.Log = slog.New(logging.NewHandler(&log, slog.LevelDebug))
		s := script(t, a, out)
		key := a.Host.FS.ReadString("/home/ana/.ssh/id_ed25519")
		if strings.Contains(s+log.String(), pass) || strings.Contains(s+log.String(), "PRIVATE KEY--") {
			t.Error("a secret was shown or logged")
		}
		if dry {
			expect(t, s, "at least 8 characters", "The two entries are different", "Dry run - this would happen", "with a passphrase")
			if a.Host.FS.Exists("/home/ana/.ssh") {
				t.Error("a dry run created files")
			}
			continue
		}
		expect(t, s, "created and read back", "SHA256:", "ed25519, with passphrase  ana", "Let this key log in to ana", "this is the last key", "ssh-ed25519 AAAA")
		if !strings.Contains(key, "OPENSSH PRIVATE KEY") || !strings.HasSuffix(a.Host.FS.ReadString("/home/ana/.ssh/authorized_keys"), " ana") {
			t.Error("the files are not as expected")
		}
	}
}
