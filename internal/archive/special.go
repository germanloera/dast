package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages/sources"
	"github.com/germanloera/dast/internal/users"
	"github.com/germanloera/dast/internal/virt"
)

// signingKeys finds the keys of repositories that are not below /etc/apt.
func signingKeys(_ context.Context, env *operation.Env) (out, notes []string, err error) {
	l, err := sources.Load(env.FS)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range l {
		for _, e := range f.Entries {
			for _, k := range strings.FieldsFunc(e.SignedBy, func(r rune) bool { return r == ',' || r == ' ' }) {
				// Those of packages come with the package.
				if match("/usr/share/keyrings/*", k) && !owned(env, k) {
					out = append(out, k)
				} else if strings.HasPrefix(k, "/") && !strings.HasPrefix(k, "/etc/apt/") && !match("/usr/share/keyrings/*", k) {
					notes = append(notes, "the key "+clean(k)+" is in an unusual place and was left out")
				}
			}
		}
	}
	return out, notes, nil
}

// owned tells whether a package brought a file.
func owned(env *operation.Env, p string) bool {
	for _, l := range env.FS.Glob("/var/lib/dpkg/info/*.list") {
		b, _ := env.FS.ReadFile(l)
		if bytes.Contains(b, []byte("\n"+p+"\n")) {
			return true
		}
	}
	return false
}

// --- Docker Compose

var composeNames = []string{"compose.yaml", "compose.yml", "compose.override.yaml", "compose.override.yml", "docker-compose.yaml", "docker-compose.yml", "docker-compose.override.yaml", "docker-compose.override.yml", ".env"}

// composeFile accepts the usual names, but not in directories of the system.
func composeFile(p string) bool {
	for _, d := range []string{"/etc/", "/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/proc/", "/sys/", "/dev/", "/run/"} {
		if strings.HasPrefix(p, d) {
			return false
		}
	}
	return path.IsAbs(p) && path.Dir(p) != "/" && slices.Contains(composeNames, path.Base(p))
}

func projects(ctx context.Context, env *operation.Env) (out, notes []string, err error) {
	op, err := docker.Registry().New(docker.ViewID, []byte("{}"))
	if err != nil {
		return nil, nil, err
	}
	if err := op.Validate(ctx, env); err != nil {
		return nil, nil, err
	}
	if err := op.Apply(ctx, env); err != nil {
		return nil, nil, err
	}
	v := op.(operation.Resulter).Result().(docker.View)
	switch {
	case !v.Has("engine"):
		return nil, []string{"Docker is not installed"}, nil
	case v.Engine == nil:
		return nil, []string{"Docker does not run, so its projects are not known. Nothing of them was saved"}, nil
	}
	for _, p := range v.Projects {
		files := slices.Clone(p.Files)
		if p.Dir != "" {
			files = append(files, path.Join(p.Dir, ".env"))
		}
		for _, f := range p.Files { // a second file beside the first counts as well
			for _, n := range composeNames {
				files = append(files, path.Join(path.Dir(f), n))
			}
		}
		for _, f := range files {
			if f = path.Clean(f); composeFile(f) {
				out = append(out, f)
			} else {
				notes = append(notes, "project "+clean(p.Name)+": "+clean(f)+" has an unusual name or place and was left out")
			}
		}
	}
	return out, notes, nil
}

// --- accounts

// Account is a person in a backup.
type Account struct {
	Name   string   `json:"name"`
	UID    int      `json:"uid"`
	GID    int      `json:"gid"`
	Group  string   `json:"group"` // the main one
	Info   string   `json:"info,omitempty"`
	Home   string   `json:"home"`
	Shell  string   `json:"shell"`
	Groups []string `json:"groups,omitempty"`
	// Hash of the password. It is a secret.
	Hash string `json:"hash,omitempty"`
}

// People are the accounts and groups in a backup.
type People struct {
	Users  []Account      `json:"users"`
	Groups map[string]int `json:"groups"` // without those of the system
}

func accounts(_ context.Context, env *operation.Env, secrets bool) (map[string][]byte, []string, error) {
	db, err := users.Load(env.FS)
	if err != nil {
		return nil, nil, err
	}
	p := People{Groups: map[string]int{}}
	hash := map[string]string{}
	var notes []string
	if secrets {
		b, err := env.FS.ReadFile("/etc/shadow")
		if err != nil {
			return nil, nil, err
		}
		for _, l := range strings.Split(string(b), "\n") {
			if x := strings.Split(l, ":"); len(x) > 2 && strings.HasPrefix(x[1], "$") {
				hash[x[0]] = x[1]
			}
		}
	} else {
		notes = []string{"the passwords of the accounts were left out"}
	}
	for _, g := range db.Groups {
		if !g.System {
			p.Groups[g.Name] = g.GID
		}
	}
	for _, u := range db.Users {
		if u.System {
			continue
		}
		a := Account{Name: u.Name, UID: u.UID, GID: u.GID, Info: u.Info, Home: u.Home, Shell: u.Shell, Groups: slices.Sorted(slices.Values(db.GroupsOf(u.Name))), Hash: hash[u.Name]}
		for _, g := range db.Groups {
			if g.GID == u.GID {
				a.Group = g.Name
			}
		}
		p.Users = append(p.Users, a)
	}
	b, err := json.MarshalIndent(p, "", "  ")
	return map[string][]byte{"users.json": append(b, '\n')}, notes, err
}

// --- libvirt

// virsh asks libvirt. Definitions go through its input and output, never
// through a command line.
func virsh(ctx context.Context, env *operation.Env, in string, args ...string) (string, error) {
	r, err := env.Run.Run(ctx, execx.Cmd{Name: "virsh", Args: append([]string{"-q", "-c", "qemu:///system"}, args...), Stdin: []byte(in), Timeout: time.Minute})
	if err == nil && r.Truncated {
		err = fmt.Errorf("the answer of libvirt is too long")
	}
	return r.Stdout, err
}

// verbs are the names that virsh has for what DAST calls net, pool and machine.
var verbs = map[string]struct{ list, dump, define, undefine, word string }{
	"net":     {"net-list", "net-dumpxml", "net-define", "net-undefine", "network"},
	"pool":    {"pool-list", "pool-dumpxml", "pool-define", "pool-undefine", "storage pool"},
	"machine": {"list", "dumpxml", "define", "undefine", "machine"},
}

func libvirtData(kinds ...string) func(context.Context, *operation.Env, bool) (map[string][]byte, []string, error) {
	return func(ctx context.Context, env *operation.Env, secrets bool) (map[string][]byte, []string, error) {
		if _, err := env.Run.Look("virsh"); execx.IsMissing(err) {
			return nil, []string{"libvirt is not installed"}, nil
		}
		out := map[string][]byte{}
		var notes []string
		for _, k := range kinds {
			v := verbs[k]
			l, err := virsh(ctx, env, "", v.list, "--all", "--name")
			if err != nil {
				return nil, nil, fmt.Errorf("libvirt does not answer, so its definitions cannot be saved: %w", err)
			}
			for _, n := range strings.Split(l, "\n") {
				if n = strings.TrimSpace(n); n == "" {
					continue
				}
				// Without --security-info passwords are left out.
				args := []string{v.dump, "--inactive"}
				if k == "machine" && secrets {
					args = append(args, "--security-info")
				}
				x, err := virsh(ctx, env, "", append(args, "--", n)...)
				if err != nil {
					notes = append(notes, "the "+v.word+" "+clean(n)+" exists only as long as it runs and was left out")
					continue
				}
				out[k+"/"+n+".xml"] = []byte(x)
			}
		}
		return out, notes, nil
	}
}

// disks lists the backups of whole machines, so that a person finds them.
func disks(ctx context.Context, env *operation.Env, _ bool) (map[string][]byte, []string, error) {
	op, err := virt.Registry().New(virt.BackupsID, []byte("{}"))
	if err != nil {
		return nil, nil, err
	}
	if err := op.Apply(ctx, env); err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(op.(operation.Resulter).Result())
	if err != nil {
		return nil, nil, err
	}
	var l []virt.Saved
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, nil, err
	}
	type found struct {
		Machine string    `json:"machine"`
		Time    time.Time `json:"time"`
		Place   string    `json:"place"`
		Size    int64     `json:"size"`
	}
	out := []found{}
	for _, s := range l {
		out = append(out, found{s.Name, s.Time, s.Dir, s.Total()})
	}
	notes := []string{"the disks are not part of this backup"}
	if len(out) == 0 {
		notes = append(notes, "there is no backup of a whole machine in "+virt.BackupDir)
	}
	b, err = json.MarshalIndent(out, "", "  ")
	return map[string][]byte{"disks.json": append(b, '\n')}, notes, err
}
