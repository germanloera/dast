package pgpkey

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A made-up version 4 key. Fingerprints are checked against GnuPG below.
var sample = append([]byte{0xc6, 10, 4, 0x60, 0, 0, 0, 22, 1, 2, 3, 4, 0xcd, 5}, "Alice"...)

func TestParse(t *testing.T) {
	keys, raw, err := Parse(sample)
	if err != nil || len(keys) != 1 || keys[0].Names[0] != "Alice" || len(keys[0].Fingerprint) != 40 || !bytes.Equal(raw, sample) {
		t.Fatalf("%+v %v", keys, err)
	}
	armor := "junk\n-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: x\n\n" + base64.StdEncoding.EncodeToString(sample) + "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n"
	again, raw, err := Parse([]byte(armor))
	if err != nil || again[0].Fingerprint != keys[0].Fingerprint || !bytes.Equal(raw, sample) {
		t.Fatalf("%+v %v", again, err)
	}
}

func TestRejects(t *testing.T) {
	secret := bytes.Clone(sample)
	secret[0] = 0xc5
	for name, b := range map[string][]byte{"empty": nil, "html": []byte("<html>not found</html>"), "cut off": sample[:8], "private": secret,
		"name first": sample[12:], "armored private": []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----")} {
		if k, _, err := Parse(b); err == nil {
			t.Errorf("accepted %s: %+v", name, k)
		}
	}
}

// Compare with GnuPG on real keys where both exist.
func TestAgainstGnuPG(t *testing.T) {
	const ring = "/usr/share/keyrings/debian-archive-keyring.gpg"
	b, err := os.ReadFile(ring)
	gpg, gerr := exec.LookPath("gpg")
	if err != nil || gerr != nil {
		t.Skip("no gpg or no Debian keyring here")
	}
	cmd := exec.Command(gpg, "--homedir", t.TempDir(), "--show-keys", "--with-colons", ring)
	out, err := cmd.Output()
	if err != nil {
		t.Skip(err)
	}
	var want []string
	primary := false
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Split(l, ":")
		if f[0] == "pub" {
			primary = true
		} else if f[0] == "fpr" && primary {
			want, primary = append(want, f[9]), false
		}
	}
	keys, _, err := Parse(b)
	if err != nil || len(keys) != len(want) || len(want) == 0 {
		t.Fatalf("%d keys, want %d: %v", len(keys), len(want), err)
	}
	for i, k := range keys {
		if k.Fingerprint != want[i] || len(k.Names) == 0 {
			t.Errorf("%+v, want %s", k, want[i])
		}
	}
}
