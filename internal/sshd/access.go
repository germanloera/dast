package sshd

import (
	"context"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/germanloera/dast/internal/authlog"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/users"
)

// Access tells how an account can log in through SSH.
type Access struct {
	User     string `json:"user"`
	Admin    bool   `json:"admin"` // can administer the computer after logging in
	Password bool   `json:"password"`
	Key      bool   `json:"key"`
	Why      string `json:"why,omitempty"` // why there is no access
	// Proof is the last login with a key that is still accepted.
	Proof time.Time `json:"proof,omitzero"`
}

// Any reports whether the account can log in at all.
func (a Access) Any() bool { return a.Password || a.Key }

// matches implements the pattern lists of sshd for names. Patterns that also
// name a host are uncertain; unsure says how to count them.
func matches(patterns []string, names []string, unsure bool) bool {
	hit := false
	for _, p := range patterns {
		not := strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(p, "!")
		p, _, host := strings.Cut(p, "@")
		for _, n := range names {
			if ok, _ := path.Match(p, n); !ok {
				continue
			}
			switch {
			case not && (!host || !unsure):
				return false
			case !not && (!host || unsure):
				hit = true
			}
		}
	}
	return hit
}

// keyFiles expands AuthorizedKeysFile for a user.
func keyFiles(c Config, u users.User) (out []string) {
	for _, p := range c["authorizedkeysfile"] {
		if p == "none" {
			continue
		}
		p = strings.NewReplacer("%%", "%", "%h", u.Home, "%u", u.Name).Replace(p)
		if !path.IsAbs(p) {
			p = path.Join(u.Home, p)
		}
		out = append(out, p)
	}
	return
}

// keys returns the fingerprints of the keys that give a user a full session.
func keys(env *operation.Env, c Config, u users.User) (out []string) {
	for _, p := range keyFiles(c, u) {
		for _, l := range strings.Split(env.FS.ReadString(p), "\n") {
			k, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(l))
			if err != nil || slices.ContainsFunc(opts, limits) {
				continue
			}
			out = append(out, ssh.FingerprintSHA256(k))
		}
	}
	return
}

// limits reports options that keep a key from being a way in for a person.
func limits(o string) bool {
	o = strings.ToLower(o)
	for _, p := range []string{"command=", "expiry-time=", "cert-authority", "principals="} {
		if strings.HasPrefix(o, p) {
			return true
		}
	}
	return false
}

// access works out whether and how a user gets in with configuration c.
func access(db *users.DB, u users.User, c Config, keys []string, now time.Time) Access {
	a := Access{User: u.Name, Admin: u.UID == 0 || db.CanAdminister(u, now)}
	groups := db.AllGroupsOf(u.Name)
	root := c.Value(RootLogin)
	allow := func(key string, names []string) bool { return len(c[key]) == 0 || matches(c[key], names, false) }
	switch {
	case users.NoLogin(u.Shell):
		a.Why = "the account has no login shell"
	case u.Expired(now):
		a.Why = "the account is expired"
	case u.UID == 0 && root != "yes" && root != "prohibit-password":
		a.Why = "root login is not allowed"
	case matches(c["denyusers"], []string{u.Name}, true) || matches(c["denygroups"], groups, true):
		a.Why = "the account or one of its groups is denied"
	case !allow(AllowUsers, []string{u.Name}):
		a.Why = "not in the list of allowed users"
	case !allow(AllowGroups, groups):
		a.Why = "not in one of the allowed groups"
	case c.Value("usepam") != "yes" && u.Password != users.PasswordSet:
		a.Why = "the password is locked"
	}
	if a.Why != "" {
		return a
	}
	password := u.Password == users.PasswordSet && (u.UID != 0 || root == "yes")
	have := map[string]bool{
		"password":             password && c.Value(PasswordAuth) == "yes",
		"keyboard-interactive": password && c.Value(Keyboard) == "yes" && c.Value("usepam") == "yes",
		"publickey":            len(keys) > 0 && c.Value(KeyAuth) == "yes",
	}
	methods := c["authenticationmethods"]
	if len(methods) == 0 || methods[0] == "any" {
		methods = []string{"password", "keyboard-interactive", "publickey"}
	}
	for _, list := range methods {
		all, key := true, true
		for _, m := range strings.Split(list, ",") {
			m, _, _ = strings.Cut(m, ":")
			all = all && have[m]
			key = key && m == "publickey"
		}
		a.Key = a.Key || all && key
		a.Password = a.Password || all && !key
	}
	if !a.Any() {
		a.Why = "no key is authorized and the password cannot be used"
	}
	return a
}

// survey is what is known about the server before a change.
type survey struct {
	db     *users.DB
	all    Config
	people []person
}

type person struct {
	u      users.User
	c      Config
	keys   []string
	access Access
}

// mostPeople keeps the examination short on computers with many accounts.
// Administrators always come first.
const mostPeople = 100

func look(ctx context.Context, env *operation.Env) (*survey, error) {
	all, err := Effective(ctx, env, "")
	if err != nil {
		return nil, err
	}
	db, err := users.Load(env.FS)
	if err != nil {
		return nil, err
	}
	s := &survey{db: db, all: all}
	var first, rest []users.User
	for _, u := range db.Users {
		if u.UID == 0 || db.IsAdmin(u.Name) || u.Name == env.User {
			first = append(first, u)
		} else if !u.System && !users.NoLogin(u.Shell) {
			rest = append(rest, u)
		}
	}
	proofs, err := authlog.Accepted(ctx, env.Run, env.FS, env.Now().AddDate(0, 0, -90), env.Now())
	if err != nil {
		env.Log.Warn("earlier logins cannot be read", "error", err)
	}
	for _, u := range append(first, rest...) {
		if len(s.people) == mostPeople {
			break
		}
		c, err := Effective(ctx, env, u.Name)
		if err != nil {
			return nil, err
		}
		p := person{u: u, c: c, keys: keys(env, c, u)}
		p.access = access(db, u, c, p.keys, env.Now())
		for _, l := range proofs {
			if l.User == u.Name && l.Fingerprint != "" && slices.Contains(p.keys, l.Fingerprint) {
				p.access.Proof = l.Time
				break // newest first
			}
		}
		s.people = append(s.people, p)
	}
	return s, nil
}

func (s *survey) list() (out []Access) {
	for _, p := range s.people {
		out = append(out, p.access)
	}
	return
}

// with predicts the access after a change. A value that differs from the
// general one comes from a Match block, which a general setting cannot change.
func (s *survey) with(set map[string]string, now time.Time) (out []Access) {
	for _, p := range s.people {
		c := Config{}
		for k, v := range p.c {
			c[k] = v
		}
		for k, v := range set {
			if slices.Equal(p.c[k], s.all[k]) {
				c[k] = strings.Fields(v)
			}
		}
		a := access(s.db, p.u, c, p.keys, now)
		a.Proof = p.access.Proof
		out = append(out, a)
	}
	return
}

func admins(l []Access) (n int) {
	for _, a := range l {
		if a.Admin && a.Any() {
			n++
		}
	}
	return
}
