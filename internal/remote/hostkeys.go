// Package remote connects to other computers through SSH. The identity of a
// server is always checked; there is no way to switch that off.
package remote

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/germanloera/dast/internal/fsx"
)

// SystemKnown is the list of servers kept by the administrator.
const SystemKnown = "/etc/ssh/ssh_known_hosts"

// Identity is what a server showed, compared with what is known about it.
type Identity struct {
	Address     string // host:port
	Key         ssh.PublicKey
	Fingerprint string
	State       State
	Known       []string // fingerprints on record, for Changed
	files       []string // where they are on record
}

// State of a server's identity.
type State int

// States.
const (
	Known   State = iota // the key is on record
	New                  // nothing is on record
	Changed              // another key is on record
	Revoked              // the key is marked as stolen or retired
)

// Hosts is the record of server keys of one person.
type Hosts struct {
	FS  fsx.FS
	Dir string // the .ssh directory
}

func (h Hosts) own() string { return path.Join(h.Dir, "known_hosts") }

// callback loads the record. Lines that cannot be read are skipped, as ssh
// does, so that one old entry does not disable all others. A server whose line
// was skipped counts as new and is asked about.
func (h Hosts) callback() (ssh.HostKeyCallback, map[string]string, error) {
	dir, err := os.MkdirTemp("", "dast-hosts-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir) // only the copies made here
	var copies []string
	names := map[string]string{}
	for i, p := range []string{h.own(), SystemKnown} {
		b, err := h.FS.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		l := strings.Split(string(b), "\n")
		for i := range l {
			if _, _, _, _, _, err := ssh.ParseKnownHosts([]byte(l[i])); err != nil && err != io.EOF {
				l[i] = ""
			}
		}
		c := filepath.Join(dir, fmt.Sprint(i))
		if err := os.WriteFile(c, []byte(strings.Join(l, "\n")), 0o600); err != nil {
			return nil, nil, err
		}
		copies, names[c] = append(copies, c), p
	}
	cb, err := knownhosts.New(copies...)
	return cb, names, err
}

// compare looks a key up.
func (h Hosts) compare(address string, remote net.Addr, key ssh.PublicKey) (Identity, error) {
	id := Identity{Address: address, Key: key, Fingerprint: ssh.FingerprintSHA256(key)}
	cb, names, err := h.callback()
	if err != nil {
		return id, err
	}
	err = cb(address, remote, key)
	var ke *knownhosts.KeyError
	var re *knownhosts.RevokedError
	switch {
	case err == nil:
	case errors.As(err, &re):
		id.State = Revoked
	case errors.As(err, &ke) && len(ke.Want) == 0:
		id.State = New
	case errors.As(err, &ke):
		id.State = Changed
		for _, k := range ke.Want {
			id.Known = append(id.Known, k.Key.Type()+" "+ssh.FingerprintSHA256(k.Key))
			if f := names[k.Filename]; !slices.Contains(id.files, f) {
				id.files = append(id.files, f)
			}
		}
	default:
		return id, err
	}
	return id, nil
}

// algorithms returns the key types on record, so that the server is asked for
// the key that can be compared. Without this, a server with several keys could
// show another one and look like an impostor.
func (h Hosts) algorithms(address string) ([]string, error) {
	cb, _, err := h.callback()
	if err != nil {
		return nil, err
	}
	var ke *knownhosts.KeyError
	if err := cb(address, &net.TCPAddr{IP: net.IPv4zero}, probe{}); !errors.As(err, &ke) {
		return nil, nil
	}
	var out []string
	for _, k := range ke.Want {
		types := []string{k.Key.Type()}
		if types[0] == ssh.KeyAlgoRSA {
			types = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
		}
		for _, t := range types {
			if !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
	}
	return out, nil
}

// probe is a key that no server has. It is used to ask for the known ones.
type probe struct{}

func (probe) Type() string                        { return "dast-probe" }
func (probe) Marshal() []byte                     { return []byte("dast-probe") }
func (probe) Verify([]byte, *ssh.Signature) error { return errors.New("not a real key") }

// Trust records the key of a server after the user has confirmed it. Keys on
// record for the same address are replaced, the rest of the file stays.
func (h Hosts) Trust(id Identity) error {
	if id.State == Revoked {
		return errors.New("this key is marked as revoked and cannot be trusted")
	}
	if slices.Contains(id.files, SystemKnown) {
		return fmt.Errorf("the old key is recorded in %s, which only the administrator of this computer should change", SystemKnown)
	}
	old, err := h.FS.ReadFile(h.own())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	meta := fsx.Meta{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()}
	if err == nil {
		if meta, err = h.FS.MetaOf(h.own()); err != nil {
			return err
		}
		if err := h.FS.WriteAtomic(h.own()+".dast-backup", old, meta); err != nil {
			return err
		}
	} else if err := h.FS.MkdirAll(h.Dir, 0o700); err != nil {
		return err
	}
	var b strings.Builder
	for _, l := range strings.SplitAfter(string(old), "\n") {
		if l != "" && !h.names(l, id.Address) {
			b.WriteString(l)
		}
	}
	text := b.String()
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	// Like ssh on Debian, the record does not reveal the names of servers.
	name := knownhosts.HashHostname(knownhosts.Normalize(id.Address))
	text += name + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(id.Key))) + "\n"
	if err := h.FS.WriteAtomic(h.own(), []byte(text), meta); err != nil {
		return err
	}
	if got, err := h.compare(id.Address, &net.TCPAddr{IP: net.IPv4zero}, id.Key); err != nil || got.State != Known {
		return errors.Join(err, errors.New("the key was written but is not found again"))
	}
	return nil
}

// names reports whether one line of the record is for an address.
func (h Hosts) names(line, address string) bool {
	marker, _, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
	if err != nil || marker != "" || key == nil {
		return false
	}
	dir, err := os.MkdirTemp("", "dast-hosts-")
	if err != nil {
		return false
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "line")
	if os.WriteFile(f, []byte(line), 0o600) != nil {
		return false
	}
	cb, err := knownhosts.New(f)
	if err != nil {
		return false
	}
	var ke *knownhosts.KeyError
	return errors.As(cb(address, &net.TCPAddr{IP: net.IPv4zero}, probe{}), &ke) && len(ke.Want) > 0
}
