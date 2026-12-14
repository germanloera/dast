package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/users"
)

// --- accounts

var (
	nameRE = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	hashRE = regexp.MustCompile(`^\$[0-9a-z]+\$[A-Za-z0-9./$=,+-]{10,300}$`)
)

// people finds the accounts and groups that are missing here. Those that exist
// are never changed.
func (r *restore) people(env *operation.Env, db *users.DB, c *Comparison) error {
	var p People
	d := json.NewDecoder(bytes.NewReader(r.a.Content["data/users.json"]))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return damaged("the list of accounts: %w", err)
	}
	uids, gids := map[int]bool{}, map[int]bool{}
	for _, u := range db.Users {
		uids[u.UID] = true
	}
	for _, g := range db.Groups {
		gids[g.GID] = true
	}
	number := func(n int) bool { return n >= 1000 && n < 60000 }
	groups := map[string]bool{}
	var names []string
	for g := range p.Groups {
		names = append(names, g)
	}
	slices.Sort(names)
	for _, g := range names {
		n := p.Groups[g]
		if !nameRE.MatchString(g) {
			return damaged("the group %q has an impossible name", clean(g))
		}
		if db.Group(g) != nil {
			c.Same++
			continue
		}
		if !number(n) || gids[n] {
			c.Notes = append(c.Notes, fmt.Sprintf("the group %s gets a new number, because %d cannot be used here", g, n))
			p.Groups[g] = 0
		}
		gids[n], groups[g] = true, true
		r.added = append(r.added, g)
		c.Changes = append(c.Changes, Difference{Path: "group " + g, What: "is missing here"})
	}
	seen := map[string]bool{}
	for _, a := range p.Users {
		if !nameRE.MatchString(a.Name) || seen[a.Name] || !plain(a.Info, 200) || strings.ContainsAny(a.Info, ":") || a.Hash != "" && !hashRE.MatchString(a.Hash) ||
			!plain(a.Home, 200) || !plain(a.Shell, 200) || a.Group != "" && !nameRE.MatchString(a.Group) || slices.ContainsFunc(a.Groups, func(g string) bool { return !nameRE.MatchString(g) }) {
			return damaged("the account %q is not possible", clean(a.Name))
		}
		seen[a.Name] = true
		if u := db.User(a.Name); u != nil {
			if u.Home != a.Home || u.Shell != a.Shell || !slices.Equal(slices.Sorted(slices.Values(db.GroupsOf(a.Name))), a.Groups) {
				c.Notes = append(c.Notes, "the account "+a.Name+" is different here and stays as it is")
			}
			c.Same++
			continue
		}
		if dir, rest, ok := inHome(a.Home + "/x"); !ok || rest != "x" || dir == "/root" || path.Clean(a.Home) != a.Home {
			c.Notes = append(c.Notes, "the account "+a.Name+" is left out, because its home directory is not below /home")
			continue
		}
		if !number(a.UID) || uids[a.UID] {
			c.Notes = append(c.Notes, fmt.Sprintf("the account %s gets a new number, because %d cannot be used here. Files copied from the other computer need a new owner", a.Name, a.UID))
			a.UID = 0
		}
		uids[a.UID] = true
		if !slices.Contains(db.Shells, a.Shell) {
			c.Notes = append(c.Notes, "the account "+a.Name+" gets the shell /bin/bash, because "+a.Shell+" is not usual here")
			a.Shell = "/bin/bash"
		}
		exists := func(g string) bool { return db.Group(g) != nil || groups[g] }
		if g := db.Group(a.Group); !exists(a.Group) || g != nil && g.System && g.Name != "users" {
			c.Notes = append(c.Notes, "the main group of "+a.Name+" is users, because "+orSome(a.Group)+" does not exist here or belongs to the system")
			a.Group = "users"
		}
		a.Groups = slices.DeleteFunc(slices.Clone(a.Groups), func(g string) bool {
			if !exists(g) {
				c.Notes = append(c.Notes, a.Name+" cannot join the group "+g+", which does not exist here")
			}
			return !exists(g)
		})
		if _, err := env.FS.Lstat(a.Home); err == nil {
			c.Notes = append(c.Notes, a.Home+" exists already. It is used as it is, and its owner stays")
		}
		r.new = append(r.new, a)
		c.Changes = append(c.Changes, Difference{Path: "user " + a.Name, What: "is missing here"})
	}
	slices.SortFunc(r.new, func(a, b Account) int { return strings.Compare(a.Name, b.Name) })
	r.numbers = p.Groups
	return nil
}

func orSome(s string) string {
	if s == "" {
		return "the old one"
	}
	return s
}

func run(ctx context.Context, env *operation.Env, name string, args ...string) error {
	_, err := env.Run.Run(ctx, execx.Cmd{Name: name, Args: args, Timeout: 2 * time.Minute})
	return err
}

// optional runs a program if it is installed.
func optional(ctx context.Context, env *operation.Env, name string, args ...string) error {
	if _, err := env.Run.Look(name); execx.IsMissing(err) {
		return nil
	}
	return run(ctx, env, name, args...)
}

// make creates what is not a file.
func (r *restore) make(ctx context.Context, env *operation.Env) error {
	for _, g := range r.added {
		args := []string{g}
		if n := r.numbers[g]; n > 0 {
			args = []string{"-g", fmt.Sprint(n), g}
		}
		if err := run(ctx, env, "groupadd", args...); err != nil {
			return err
		}
	}
	r.made = map[string]uint64{}
	for _, a := range r.new {
		_, err := env.FS.Lstat(a.Home)
		fresh := err != nil
		args := []string{"-m", "-N", "-g", a.Group, "-c", a.Info, "-d", a.Home, "-s", a.Shell}
		if a.UID > 0 {
			args = append(args, "-u", fmt.Sprint(a.UID))
		}
		if len(a.Groups) > 0 {
			args = append(args, "-G", strings.Join(a.Groups, ","))
		}
		err = run(ctx, env, "useradd", append(args, a.Name)...)
		if st, serr := env.FS.Lstat(a.Home); fresh && serr == nil {
			r.made[a.Home] = st.Sys().(*syscall.Stat_t).Ino
		}
		if err != nil {
			return err
		}
		if a.Hash != "" {
			// Over the input, never in a command line.
			if _, err := env.Run.Run(ctx, execx.Cmd{Name: "chpasswd", Args: []string{"-e"}, Stdin: []byte(a.Name + ":" + a.Hash + "\n")}); err != nil {
				return errors.New(strings.ReplaceAll(err.Error(), a.Hash, "[hidden]"))
			}
		}
	}
	for _, d := range r.defs {
		if _, err := virsh(ctx, env, d.xml, verbs[d.kind].define, "/dev/stdin"); err != nil {
			return fmt.Errorf("libvirt does not accept the %s %s: %w", verbs[d.kind].word, d.name, err)
		}
		r.did2 = append(r.did2, d)
	}
	return nil
}

// check looks at what make did.
func (r *restore) check(ctx context.Context, env *operation.Env) error {
	if len(r.new)+len(r.added) > 0 {
		db, err := users.Load(env.FS)
		if err != nil {
			return err
		}
		for _, g := range r.added {
			if x := db.Group(g); x == nil || r.numbers[g] > 0 && x.GID != r.numbers[g] {
				return fmt.Errorf("the group %s was not created as wanted", g)
			}
		}
		for _, a := range r.new {
			u := db.User(a.Name)
			if u == nil || a.UID > 0 && u.UID != a.UID || u.Home != a.Home || u.Shell != a.Shell || !slices.Equal(slices.Sorted(slices.Values(db.GroupsOf(a.Name))), slices.Sorted(slices.Values(a.Groups))) {
				return fmt.Errorf("the account %s was not created as wanted", a.Name)
			}
			if (a.Hash != "") != (u.Password == users.PasswordSet) {
				return fmt.Errorf("the password of %s is not as in the backup", a.Name)
			}
		}
	}
	for _, d := range r.defs {
		if _, err := dump(ctx, env, d.kind, d.name, false); err != nil {
			return err
		}
	}
	return nil
}

func (r *restore) unmake(ctx context.Context, env *operation.Env) error {
	var errs []error
	for h, ino := range r.made {
		// Only the directory that this run created, with what useradd put in.
		st, err := env.FS.Lstat(h)
		if err != nil || st.Sys().(*syscall.Stat_t).Ino != ino {
			continue
		}
		root, err := os.OpenRoot(env.FS.Host(path.Dir(h)))
		if err == nil {
			err = root.RemoveAll(path.Base(h))
			root.Close()
		}
		errs = append(errs, err)
	}
	for _, d := range slices.Backward(r.did2) {
		v := verbs[d.kind]
		var err error
		if d.old != "" {
			_, err = virsh(ctx, env, d.old, v.define, "/dev/stdin")
		} else {
			args := []string{v.undefine, d.name}
			if d.kind == "machine" {
				args = []string{v.undefine, "--keep-nvram", d.name}
			}
			_, err = virsh(ctx, env, "", args...)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (r *restore) unmade(ctx context.Context, env *operation.Env) error {
	for h := range r.made {
		if env.FS.Exists(h) {
			return fmt.Errorf("%s is still there", h)
		}
	}
	for _, d := range r.did2 {
		x, err := dump(ctx, env, d.kind, d.name, true)
		if d.old == "" && err == nil || d.old != "" && x != d.old {
			return fmt.Errorf("the %s %s did not return", verbs[d.kind].word, d.name)
		}
	}
	return nil
}

// --- definitions of libvirt

type definition struct{ kind, name, xml, old string }

var (
	uuidRE   = regexp.MustCompile(`<uuid>[0-9a-f-]+</uuid>`)
	nameTag  = regexp.MustCompile(`<name>([^<]*)</name>`)
	sourceRE = regexp.MustCompile(`<source (?:file|dev)='([^']*)'`)
)

func dump(ctx context.Context, env *operation.Env, kind, name string, secrets bool) (string, error) {
	args := []string{verbs[kind].dump, "--inactive"}
	if kind == "machine" && secrets {
		args = append(args, "--security-info")
	}
	return virsh(ctx, env, "", append(args, "--", name)...)
}

func (r *restore) definitions(ctx context.Context, env *operation.Env, c *Comparison) error {
	var want []definition
	for _, e := range r.a.Entries {
		if e.Area == r.area.ID && e.Kind == Data {
			kind, name, _ := strings.Cut(strings.TrimSuffix(e.Path, ".xml"), "/")
			x := string(r.a.Content[e.name()])
			if m := nameTag.FindStringSubmatch(x); m == nil || m[1] != name || !plain(strings.NewReplacer("\n", "", "\t", "").Replace(x), maxFile) {
				return damaged("%s defines something else", clean(e.Path))
			}
			want = append(want, definition{kind: kind, name: name, xml: x})
		}
	}
	if len(want) == 0 {
		return nil
	}
	if _, err := env.Run.Look("virsh"); execx.IsMissing(err) {
		return errors.New("libvirt is not installed. Install it under Virtualization first")
	}
	for _, d := range want {
		v := verbs[d.kind]
		l, err := virsh(ctx, env, "", v.list, "--all", "--name")
		if err != nil {
			return fmt.Errorf("libvirt does not answer: %w", err)
		}
		label := v.word + " " + d.name
		if !slices.ContainsFunc(strings.Split(l, "\n"), func(s string) bool { return strings.TrimSpace(s) == d.name }) {
			c.Changes = append(c.Changes, Difference{Path: label, What: "is missing here"})
		} else {
			shown, err := dump(ctx, env, d.kind, d.name, r.a.Secrets)
			if err != nil {
				return fmt.Errorf("the %s cannot be read: %w", label, err)
			}
			// The number must stay: others refer to it.
			d.xml = uuidRE.ReplaceAllString(d.xml, uuidRE.FindString(shown))
			if strings.TrimSpace(shown) == strings.TrimSpace(d.xml) {
				c.Same++
				continue
			}
			if d.old, err = dump(ctx, env, d.kind, d.name, true); err != nil {
				return err
			}
			if strings.Contains(d.old, "passwd=") && !strings.Contains(d.xml, "passwd=") {
				c.Notes = append(c.Notes, "the password of the screen of "+d.name+" is not in the backup, so the machine will have none. Set it again before you start it")
			}
			lines := textDiff(shown, d.xml)
			for i, s := range lines {
				if strings.Contains(s, "passwd=") || recognised(s) {
					lines[i] = s[:2] + "a line with a password is not shown"
				}
			}
			c.Changes = append(c.Changes, Difference{Path: label, What: "other settings", Lines: lines})
		}
		for _, m := range sourceRE.FindAllStringSubmatch(d.xml, -1) {
			if !env.FS.Exists(m[1]) {
				c.Notes = append(c.Notes, "the "+label+" uses "+clean(m[1])+", which does not exist here")
			}
		}
		r.defs = append(r.defs, d)
	}
	if len(r.defs) > 0 {
		c.Notes = append(c.Notes, "nothing is started or stopped. What runs uses the new settings after it was switched off")
	}
	order := []string{"net", "pool", "machine"}
	slices.SortStableFunc(r.defs, func(a, b definition) int {
		return slices.Index(order, a.kind) - slices.Index(order, b.kind)
	})
	return nil
}
