// Package users manages local users, groups and sudo rules with the tools of
// the passwd package.
package users

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/fsx"
)

// AccountFiles are everything the account tools change. They are backed up
// before each change.
var AccountFiles = []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/subuid", "/etc/subgid"}

// AdminGroups give sudo rights on Debian, Ubuntu and derivatives.
var AdminGroups = []string{"sudo", "admin", "wheel"}

// RootGroups lists groups whose members can gain full control.
var RootGroups = map[string]string{
	"docker": "containers can read and change every file", "lxd": "containers can read and change every file",
	"incus-admin": "containers can read and change every file", "libvirt": "virtual machines can access every disk",
	"disk": "gives raw access to every disk", "shadow": "gives access to all password hashes",
}

// Password states.
const (
	PasswordSet    = "set"
	PasswordLocked = "locked"
	PasswordNone   = "none" // no login with a password is possible
	PasswordEmpty  = "empty"
)

// User is a local account.
type User struct {
	Name   string
	UID    int
	GID    int
	Info   string
	Home   string
	Shell  string
	System bool // root, service accounts and nobody

	// Known only to root.
	Password  string
	Changed   int // day of the last password change, 0 if it must be changed
	MaxDays   int
	ExpiresOn int // day since 1970 on which the account stops working, or -1
}

// Group is a local group.
type Group struct {
	Name    string
	GID     int
	Members []string
	System  bool
}

// DB is the content of the account files.
type DB struct {
	Users  []User
	Groups []Group
	// Shadow reports whether password states could be read.
	Shadow bool
	Shells []string
	// sudoers holds all sudo rules that can be read, without comments.
	sudoers []string
}

func lines(s string) []string { return strings.Split(strings.TrimRight(s, "\n"), "\n") }

// Load reads the local account files. Directory services are not included,
// because their accounts cannot be changed here.
func Load(f fsx.FS) (*DB, error) {
	passwd, err := f.ReadFile("/etc/passwd")
	if err != nil {
		return nil, err
	}
	group, err := f.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	d := &DB{}
	ids := map[string]int{"UID_MIN": 1000, "UID_MAX": 60000, "GID_MIN": 1000, "GID_MAX": 60000}
	for _, l := range lines(f.ReadString("/etc/login.defs")) {
		if x := strings.Fields(l); len(x) >= 2 {
			if _, ok := ids[x[0]]; ok {
				if n, err := strconv.Atoi(x[1]); err == nil {
					ids[x[0]] = n
				}
			}
		}
	}
	for _, l := range lines(string(passwd)) {
		x := strings.Split(l, ":")
		if len(x) != 7 {
			continue
		}
		uid, e1 := strconv.Atoi(x[2])
		gid, e2 := strconv.Atoi(x[3])
		if e1 != nil || e2 != nil {
			continue
		}
		d.Users = append(d.Users, User{Name: x[0], UID: uid, GID: gid, Info: x[4], Home: x[5], Shell: x[6], ExpiresOn: -1, MaxDays: -1,
			System: uid < ids["UID_MIN"] || uid > ids["UID_MAX"]})
	}
	for _, l := range lines(string(group)) {
		x := strings.Split(l, ":")
		if len(x) != 4 {
			continue
		}
		gid, err := strconv.Atoi(x[2])
		if err != nil {
			continue
		}
		g := Group{Name: x[0], GID: gid, System: gid < ids["GID_MIN"] || gid > ids["GID_MAX"]}
		if x[3] != "" {
			g.Members = strings.Split(x[3], ",")
		}
		d.Groups = append(d.Groups, g)
	}
	shadow, err := f.ReadFile("/etc/shadow")
	if d.Shadow = err == nil; !d.Shadow && !errors.Is(err, fs.ErrPermission) && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, l := range lines(string(shadow)) {
		x := strings.Split(l, ":")
		if len(x) != 9 {
			continue
		}
		u := d.User(x[0])
		if u == nil {
			continue
		}
		num := func(s string) int {
			if n, err := strconv.Atoi(s); err == nil {
				return n
			}
			return -1
		}
		u.Password, u.Changed, u.MaxDays, u.ExpiresOn = passwordState(x[1]), num(x[2]), num(x[4]), num(x[7])
	}
	for _, l := range lines(f.ReadString("/etc/shells")) {
		if strings.HasPrefix(l, "/") {
			d.Shells = append(d.Shells, strings.TrimSpace(l))
		}
	}
	for _, p := range append([]string{"/etc/sudoers"}, f.Glob("/etc/sudoers.d/*")...) {
		for _, l := range lines(f.ReadString(p)) {
			if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
				d.sudoers = append(d.sudoers, l)
			}
		}
	}
	return d, nil
}

func passwordState(hash string) string {
	switch {
	case hash == "":
		return PasswordEmpty
	case strings.HasPrefix(hash, "!") && strings.HasPrefix(strings.TrimLeft(hash, "!"), "$"):
		return PasswordLocked
	case strings.HasPrefix(hash, "$"):
		return PasswordSet
	}
	return PasswordNone
}

// User returns a user, or nil.
func (d *DB) User(name string) *User {
	for i := range d.Users {
		if d.Users[i].Name == name {
			return &d.Users[i]
		}
	}
	return nil
}

// Group returns a group, or nil.
func (d *DB) Group(name string) *Group {
	for i := range d.Groups {
		if d.Groups[i].Name == name {
			return &d.Groups[i]
		}
	}
	return nil
}

// GroupsOf returns the supplementary groups of a user.
func (d *DB) GroupsOf(name string) []string {
	var out []string
	for _, g := range d.Groups {
		if slices.Contains(g.Members, name) {
			out = append(out, g.Name)
		}
	}
	return out
}

// AllGroupsOf also includes the primary group.
func (d *DB) AllGroupsOf(name string) []string {
	out := d.GroupsOf(name)
	if u := d.User(name); u != nil {
		out = append(out, d.primary(u))
	}
	return out
}

func (d *DB) primary(u *User) string {
	for _, g := range d.Groups {
		if g.GID == u.GID {
			return g.Name
		}
	}
	return strconv.Itoa(u.GID)
}

// IsAdmin reports whether a user has full sudo rights through a group.
func (d *DB) IsAdmin(name string) bool {
	u := d.User(name)
	if u == nil {
		return false
	}
	return slices.Contains(AdminGroups, d.primary(u)) ||
		slices.ContainsFunc(d.GroupsOf(name), func(g string) bool { return slices.Contains(AdminGroups, g) })
}

// AdminGroup is the group that makes administrators here.
func (d *DB) AdminGroup() string {
	for _, g := range AdminGroups {
		if d.Group(g) != nil {
			return g
		}
	}
	return ""
}

func day(t time.Time) int { return int(t.Unix() / 86400) }

// Expired reports whether the account no longer accepts logins.
func (u User) Expired(now time.Time) bool { return u.ExpiresOn >= 0 && u.ExpiresOn <= day(now) }

// NoLogin reports whether a shell only refuses logins.
func NoLogin(shell string) bool {
	return slices.Contains([]string{"nologin", "false", "true", "sync"}, path.Base(shell))
}

// CanAdminister reports whether a user can log in and use sudo now.
func (d *DB) CanAdminister(u User, now time.Time) bool {
	if !d.IsAdmin(u.Name) || u.Expired(now) || NoLogin(u.Shell) {
		return false
	}
	if u.Password == PasswordSet {
		return true
	}
	// Without a password, for example with an SSH key only, sudo works just
	// for rules that do not ask for one.
	for _, l := range d.sudoers {
		who := strings.Fields(l)[0]
		mine := who == u.Name || strings.HasPrefix(who, "%") && (slices.Contains(d.GroupsOf(u.Name), who[1:]) || d.primary(&u) == who[1:])
		if mine && strings.Contains(l, "NOPASSWD:") {
			return true
		}
	}
	return false
}

// Passwordless lists the users and groups ("%name") that may do everything
// through sudo without a password. Only root can read the rules.
func (d *DB) Passwordless() (out []string) {
	for _, l := range d.sudoers {
		who := strings.Fields(l)[0]
		_, what, ok := strings.Cut(l, "NOPASSWD:")
		if what = strings.TrimSpace(what); ok && who != "root" && !strings.HasPrefix(who, "Defaults") && (what == "ALL" || strings.HasPrefix(what, "ALL,")) && !slices.Contains(out, who) {
			out = append(out, who)
		}
	}
	slices.Sort(out)
	return
}

// keepAdmin returns an error if the change from d to after would leave the
// computer without a working administrator.
func (d *DB) keepAdmin(after *DB, now time.Time) error {
	if !d.Shadow {
		return nil // only in a dry run; the real run is done by root
	}
	count := func(x *DB) (n int) {
		for _, u := range x.Users {
			if x.CanAdminister(u, now) {
				n++
			}
		}
		return
	}
	if count(d) > 0 && count(after) == 0 {
		return errors.New("this would leave the computer without a working administrator; give another user administrator rights first")
	}
	return nil
}

// clone copies a DB, to work out what a change would lead to.
func (d *DB) clone() *DB {
	c := *d
	c.Users, c.Groups = slices.Clone(d.Users), slices.Clone(d.Groups)
	for i := range c.Groups {
		c.Groups[i].Members = slices.Clone(c.Groups[i].Members)
	}
	return &c
}

func (d *DB) setGroups(name string, groups []string) {
	for i := range d.Groups {
		g := &d.Groups[i]
		g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == name })
		if slices.Contains(groups, g.Name) {
			g.Members = append(g.Members, name)
		}
	}
}

func (d *DB) drop(name string) {
	d.setGroups(name, nil)
	d.Users = slices.DeleteFunc(d.Users, func(u User) bool { return u.Name == name })
}

// changeable returns a user that DAST may change.
func (d *DB) changeable(name string) (*User, error) {
	u := d.User(name)
	switch {
	case u == nil:
		return nil, fmt.Errorf("there is no local user %q", name)
	case u.System:
		return nil, fmt.Errorf("%s is a system account; DAST does not change those", name)
	}
	return u, nil
}

// state describes the accounts for fingerprints, without password hashes.
func (d *DB) state() string {
	var b strings.Builder
	for _, u := range d.Users {
		fmt.Fprintf(&b, "%+v\n", u)
	}
	for _, g := range d.Groups {
		fmt.Fprintf(&b, "%+v\n", g)
	}
	return b.String()
}
