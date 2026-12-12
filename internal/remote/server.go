package remote

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/validation"
)

// Server is a connection profile. It has no field for a password on purpose.
type Server struct {
	Alias       string    `json:"alias"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	User        string    `json:"user"`
	Fingerprint string    `json:"fingerprint,omitempty"` // of the server's key
	Key         string    `json:"key,omitempty"`         // path of the private key
	Last        time.Time `json:"last,omitzero"`
}

// Address is the host and port to connect to.
func (s Server) Address() string { return net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) }

func (s Server) String() string {
	if s.Port == 22 {
		return s.User + "@" + s.Host
	}
	return s.User + "@" + s.Address()
}

// Names on other systems may have capitals, dots or a domain.
var userRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@\\$-]{0,63}$`)

// ParseTarget reads "user@host". The host is a name or an IP address.
func ParseTarget(s string) (user, host string, err error) {
	i := strings.LastIndex(s, "@")
	if i < 0 {
		return "", "", errors.New("write it as user@host, for example ana@192.168.1.100")
	}
	user, host = s[:i], strings.TrimSuffix(strings.TrimPrefix(s[i+1:], "["), "]")
	if !userRE.MatchString(user) {
		return "", "", fmt.Errorf("invalid user name %q", user)
	}
	if validation.IP(host) == nil {
		return user, host, nil
	}
	// An address with a typing mistake must not be looked up as a name.
	if strings.Trim(host, "0123456789.") == "" || strings.Contains(host, ":") {
		return "", "", fmt.Errorf("invalid IP address %q", host)
	}
	return user, host, validation.Hostname(host)
}

// Validate checks a profile.
func (s Server) Validate() error {
	if _, _, err := ParseTarget(s.User + "@" + s.Host); err != nil {
		return err
	}
	if err := validation.Port(strconv.Itoa(s.Port)); err != nil {
		return err
	}
	if s.Alias == "" || len(s.Alias) > 60 || strings.ContainsFunc(s.Alias, unicode.IsControl) || s.Alias != strings.TrimSpace(s.Alias) {
		return errors.New("the name must have 1 to 60 characters")
	}
	if s.Key != "" {
		return validation.AbsPath(s.Key)
	}
	return nil
}

// Book is the file with the profiles.
type Book struct {
	FS   fsx.FS
	Path string
}

type bookFile struct {
	Version int      `json:"version"`
	Servers []Server `json:"servers"`
}

// Load reads all profiles.
func (b Book) Load() ([]Server, error) {
	raw, err := b.FS.ReadFile(b.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f bookFile
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", b.Path, err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("%s was written by another version of DAST", b.Path)
	}
	for _, s := range f.Servers {
		if err := s.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", b.Path, s.Alias, err)
		}
	}
	return f.Servers, nil
}

func (b Book) save(l []Server) error {
	slices.SortFunc(l, func(x, y Server) int { return strings.Compare(strings.ToLower(x.Alias), strings.ToLower(y.Alias)) })
	raw, err := json.MarshalIndent(bookFile{1, l}, "", "  ")
	if err != nil {
		return err
	}
	if err := b.FS.MkdirAll(path.Dir(b.Path), 0o700); err != nil {
		return err
	}
	return b.FS.WriteAtomic(b.Path, append(raw, '\n'), fsx.Meta{Mode: 0o600, UID: os.Getuid(), GID: os.Getgid()})
}

// Put adds a profile or replaces the one called old.
func (b Book) Put(old string, s Server) error {
	if err := s.Validate(); err != nil {
		return err
	}
	l, err := b.Load()
	if err != nil {
		return err
	}
	l = slices.DeleteFunc(l, func(x Server) bool { return old != "" && x.Alias == old })
	if slices.ContainsFunc(l, func(x Server) bool { return strings.EqualFold(x.Alias, s.Alias) }) {
		return fmt.Errorf("there is already a server called %q", s.Alias)
	}
	return b.save(append(l, s))
}

// Remove deletes a profile. Nothing changes on the server.
func (b Book) Remove(alias string) error {
	l, err := b.Load()
	if err != nil {
		return err
	}
	return b.save(slices.DeleteFunc(l, func(x Server) bool { return x.Alias == alias }))
}
