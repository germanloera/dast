package virt

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/sshkeys"
)

// Cloud is the data that a ready image reads at its first start.
type Cloud struct {
	Host string   `json:"host,omitempty"`
	User string   `json:"user"`
	Keys []string `json:"keys,omitempty"`
	// Hash is a scrambled password. The password itself never leaves the
	// screen where it was typed.
	Hash string `json:"hash,omitempty"`
}

var (
	userRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	hashRE = regexp.MustCompile(`^\$6\$(rounds=[0-9]{4,9}\$)?[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}$`)
	hostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidUser checks the name of the first user.
func ValidUser(s string) error {
	if !userRE.MatchString(s) {
		return errors.New("use small letters, digits, _ and -, starting with a letter")
	}
	if s == "root" {
		return errors.New("choose a user other than root, who then uses sudo")
	}
	return nil
}

// ValidHost checks the name that the system in a machine gets.
func ValidHost(s string) error {
	if !hostRE.MatchString(s) {
		return errors.New("use small letters, digits and -")
	}
	return nil
}

func (c Cloud) check() error {
	if err := ValidUser(c.User); err != nil {
		return fmt.Errorf("user: %w", err)
	}
	if err := ValidHost(c.Host); err != nil {
		return fmt.Errorf("name of the system: %w", err)
	}
	if c.Hash == "" && len(c.Keys) == 0 {
		return errors.New("without an SSH key and a password nobody could log in")
	}
	if c.Hash != "" && !hashRE.MatchString(c.Hash) {
		return errors.New("the password must come as SHA-512 crypt, never in plain text")
	}
	for _, k := range c.Keys {
		if _, _, err := sshkeys.ParsePublic(k); err != nil || strings.ContainsAny(k, "\n\r") {
			return errors.Join(errors.New("one of the SSH keys is not a public key"), err)
		}
	}
	return nil
}

// files are what cloud-init reads. JSON is also YAML and needs no care with
// quotes.
func (c Cloud) files(id string) (user, meta []byte) {
	u := map[string]any{"name": c.User, "gecos": c.User, "shell": "/bin/bash", "groups": []string{"sudo"}, "lock_passwd": c.Hash == ""}
	if len(c.Keys) > 0 {
		u["ssh_authorized_keys"] = c.Keys
	}
	if c.Hash != "" {
		u["hashed_passwd"], u["sudo"] = c.Hash, "ALL=(ALL:ALL) ALL"
	} else {
		u["sudo"] = "ALL=(ALL:ALL) NOPASSWD:ALL"
	}
	a, _ := json.MarshalIndent(map[string]any{"hostname": c.Host, "users": []any{u}}, "", " ")
	b, _ := json.Marshal(map[string]string{"instance-id": id, "local-hostname": c.Host})
	return append([]byte("#cloud-config\n"), append(a, '\n')...), append(b, '\n')
}

// --- an ISO 9660 image with two files

const sector = 2048

// both writes a number in both byte orders, as ISO 9660 wants it.
func both(b []byte, n uint32) {
	binary.LittleEndian.PutUint32(b, n)
	binary.BigEndian.PutUint32(b[4:], n)
}

func both16(b []byte, n uint16) {
	binary.LittleEndian.PutUint16(b, n)
	binary.BigEndian.PutUint16(b[2:], n)
}

type isoFile struct {
	name string
	data []byte
}

// record is an entry of a directory.
func record(name string, at, size uint32, dir bool, t time.Time) []byte {
	n := 33 + len(name)
	n += n % 2
	b := make([]byte, n)
	b[0] = byte(n)
	both(b[2:], at)
	both(b[10:], size)
	t = t.UTC()
	copy(b[18:], []byte{byte(t.Year() - 1900), byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second()), 0})
	if dir {
		b[25] = 2
	}
	both16(b[28:], 1)
	b[32] = byte(len(name))
	copy(b[33:], name)
	return b
}

// iso makes an image with files in its top directory. The names have to be in
// order.
func iso(label string, files []isoFile, t time.Time) []byte {
	const pathL, pathM, root, first = 18, 19, 20, 21
	dir := append(record("\x00", root, sector, true, t), record("\x01", root, sector, true, t)...)
	var body bytes.Buffer
	for _, f := range files {
		dir = append(dir, record(f.name, uint32(first+body.Len()/sector), uint32(len(f.data)), false, t)...)
		body.Write(f.data)
		body.Write(make([]byte, (sector-len(f.data)%sector)%sector))
	}
	// Some programs read further than they need, so a little space follows.
	total := uint32(first + body.Len()/sector + 150)
	img := make([]byte, total*sector)
	put := func(b []byte, s string) { copy(b, s+strings.Repeat(" ", len(b)-len(s))) }

	p := img[16*sector:]
	copy(p, "\x01CD001\x01")
	put(p[8:40], "LINUX")
	put(p[40:72], label)
	both(p[80:], total)
	both16(p[120:], 1)
	both16(p[124:], 1)
	both16(p[128:], sector)
	both(p[132:], 10) // size of the path table
	binary.LittleEndian.PutUint32(p[140:], pathL)
	binary.BigEndian.PutUint32(p[148:], pathM)
	copy(p[156:], record("\x00", root, sector, true, t))
	put(p[190:813], "")
	when := t.UTC().Format("20060102150405") + "00\x00"
	copy(p[813:], when)
	copy(p[830:], when)
	copy(p[847:], "0000000000000000\x00")
	copy(p[864:], "0000000000000000\x00")
	p[881] = 1

	copy(img[17*sector:], "\xffCD001\x01")
	for i, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		b := img[(pathL+i)*sector:]
		b[0] = 1
		order.PutUint32(b[2:], root)
		order.PutUint16(b[6:], 1)
	}
	copy(img[root*sector:], dir)
	copy(img[first*sector:], body.Bytes())
	return img
}

// seed is the image that cloud-init looks for.
func (c Cloud) seed(id string, now time.Time) []byte {
	u, m := c.files(id)
	return iso("cidata", []isoFile{{"META-DATA.;1", m}, {"USER-DATA.;1", u}}, now)
}

// --- passwords

const (
	crypt64     = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	cryptRounds = 200000
)

// Scramble makes a one-way form of a password that Linux knows as $6$.
func Scramble(password string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt) // never fails
	for i := range salt {
		salt[i] = crypt64[salt[i]&63]
	}
	return sha512crypt([]byte(password), string(salt), cryptRounds)
}

// sha512crypt follows the description by Ulrich Drepper.
func sha512crypt(key []byte, salt string, rounds int) string {
	sum := func(parts ...[]byte) []byte {
		h := sha512.New()
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	fill := func(block []byte, n int) []byte { return bytes.Repeat(block, n/len(block)+1)[:n] }
	s := []byte(salt)
	b := sum(key, s, key)
	a := sha512.New()
	a.Write(key)
	a.Write(s)
	a.Write(fill(b, len(key)))
	for n := len(key); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(b)
		} else {
			a.Write(key)
		}
	}
	c := a.Sum(nil)
	p := fill(sum(bytes.Repeat(key, len(key))), len(key))
	q := fill(sum(bytes.Repeat(s, 16+int(c[0]))), len(s))
	for i := range rounds {
		h := sha512.New()
		if i%2 != 0 {
			h.Write(p)
		} else {
			h.Write(c)
		}
		if i%3 != 0 {
			h.Write(q)
		}
		if i%7 != 0 {
			h.Write(p)
		}
		if i%2 != 0 {
			h.Write(c)
		} else {
			h.Write(p)
		}
		c = h.Sum(nil)
	}
	var out strings.Builder
	put := func(x, y, z byte, n int) {
		w := uint(x)<<16 | uint(y)<<8 | uint(z)
		for ; n > 0; n-- {
			out.WriteByte(crypt64[w&63])
			w >>= 6
		}
	}
	for i := range 21 {
		x := [3]int{i, i + 21, i + 42}
		put(c[x[i%3]], c[x[(i+1)%3]], c[x[(i+2)%3]], 4)
	}
	put(0, 0, c[63], 2)
	r := ""
	if rounds != 5000 {
		r = fmt.Sprintf("rounds=%d$", rounds)
	}
	return "$6$" + r + salt + "$" + out.String()
}
