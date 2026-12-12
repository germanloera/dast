package packages

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages/pgpkey"
	"github.com/germanloera/dast/internal/packages/sources"
)

// Operation IDs.
const (
	RepositoryID = "packages.repository"
	PinID        = "packages.pin"
)

// KeyDir holds keys that DAST adds.
const KeyDir = "/etc/apt/keyrings"

// Actions of RepositoryParams.
const (
	Add     = "add"
	Edit    = "edit"
	Enable  = "enable"
	Disable = "disable"
	Delete  = "remove"
)

// RepositoryParams describes a change to one repository. File and Index name
// an existing one; Name is used for a new one.
type RepositoryParams struct {
	Action string        `json:"action"`
	File   string        `json:"file,omitempty"`
	Index  int           `json:"index,omitempty"`
	Name   string        `json:"name,omitempty"`
	Entry  sources.Entry `json:"entry,omitzero"`
	Key    string        `json:"key,omitempty"` // base64 of a key file
}

var (
	repoNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	fileRE     = regexp.MustCompile(`^/etc/apt/sources\.list\.d/[A-Za-z0-9_.-]+\.(list|sources)$`)
)

type repository struct {
	p       RepositoryParams
	keyData []byte
	keys    []pgpkey.Key
	file    string
	content string // new content of file, "" to delete it
	check   string // the changed entry alone, "" if it ends up disabled
}

func newRepository(p RepositoryParams) operation.Operation { return &repository{p: p} }

func (*repository) ID() string             { return RepositoryID }
func (*repository) Level() operation.Level { return operation.Reversible }

func (r *repository) Validate(_ context.Context, env *operation.Env) error {
	switch r.p.Action {
	case Add:
		if !repoNameRE.MatchString(r.p.Name) {
			return errors.New("the name may contain only small letters, digits, dots, dashes and underscores")
		}
		r.file = sources.PartsDir + "/" + r.p.Name + ".sources"
		if _, err := env.FS.Lstat(r.file); !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s exists already; choose another name", r.file)
		}
	case Edit, Enable, Disable, Delete:
		if r.file = r.p.File; r.file != sources.MainFile && !fileRE.MatchString(r.file) {
			return fmt.Errorf("%q is not an APT source file", r.file)
		}
	default:
		return fmt.Errorf("unknown action %q", r.p.Action)
	}
	if r.p.Key != "" {
		if r.p.Action != Add && r.p.Action != Edit {
			return errors.New("a key can only be given when adding or editing")
		}
		b, err := base64.StdEncoding.DecodeString(r.p.Key)
		if err != nil {
			return errors.New("the key was not transmitted correctly")
		}
		if r.keys, r.keyData, err = pgpkey.Parse(b); err != nil {
			return err
		}
		r.p.Entry.SignedBy = KeyDir + "/" + r.keyName() + ".gpg"
	}
	if r.p.Action == Add || r.p.Action == Edit {
		return r.p.Entry.Validate()
	}
	return nil
}

func (r *repository) keyName() string {
	if r.p.Action == Add {
		return r.p.Name
	}
	// Named after the key, so that other repositories in the file keep theirs.
	return base(r.file) + "-" + strings.ToLower(r.keys[0].Fingerprint[len(r.keys[0].Fingerprint)-16:])
}

func (r *repository) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	var p operation.Plan
	old, entry := "", r.p.Entry
	if r.p.Action == Add {
		r.content = sources.Format(entry)
		r.check = r.content
		p.Files = append(p.Files, operation.FileChange{Path: r.file, Action: "create"})
	} else {
		b, err := env.FS.ReadFile(r.file)
		if err != nil {
			return p, err
		}
		old = string(b)
		f := sources.Parse(r.file, old)
		if r.p.Index < 0 || r.p.Index >= len(f.Entries) {
			return p, errors.New("this repository is no longer in the file; refresh the list")
		}
		entry = f.Entries[r.p.Index]
		switch r.p.Action {
		case Edit:
			err = f.Update(r.p.Index, r.p.Entry)
			entry = r.p.Entry
			entry.Enabled = f.Entries[r.p.Index].Enabled
		case Enable, Disable:
			entry.Enabled = r.p.Action == Enable
			err = f.SetEnabled(r.p.Index, entry.Enabled)
		case Delete:
			entry.Enabled = false
			err = f.Remove(r.p.Index)
		}
		if err != nil {
			return p, err
		}
		r.content, r.check = f.String(), ""
		if entry.Enabled {
			if r.check, err = f.Isolated(r.p.Index); err != nil {
				return p, err
			}
		}
		what := "replace content"
		if strings.TrimSpace(r.content) == "" && r.file != sources.MainFile {
			r.content, what = "", "remove"
		}
		p.Files = append(p.Files, operation.FileChange{Path: r.file, Action: what})
	}
	if r.content == old && r.keyData == nil {
		p.Nothing = true
		return p, nil
	}

	p.Summary = fmt.Sprintf("%s repository %s %s", map[string]string{Add: "Add", Edit: "Change", Enable: "Enable", Disable: "Disable", Delete: "Remove"}[r.p.Action],
		strings.Join(entry.URIs, " "), strings.Join(entry.Suites, " "))
	if entry.Trusted && entry.Enabled {
		p.Warnings = append(p.Warnings, "this repository has signature checks switched off (trusted=yes): anyone who controls the connection can install software on this computer")
	}
	if r.check != "" {
		p.Commands = append(p.Commands, "apt-get update, limited to this repository")
		for _, u := range entry.URIs {
			if strings.HasPrefix(u, "http:") {
				p.Warnings = append(p.Warnings, "the address is not encrypted; others can see what is downloaded, but signatures still protect the content")
				break
			}
		}
	}
	if r.p.Action == Add {
		p.Warnings = append(p.Warnings, "software from this repository runs with full rights on this computer, so add it only if you trust its owner")
	}
	if r.keyData != nil {
		kp := entry.SignedBy
		if !env.FS.Exists(KeyDir) {
			p.Files = append(p.Files, operation.FileChange{Path: KeyDir, Action: "create"})
		}
		switch cur, err := env.FS.ReadFile(kp); {
		case err == nil && !bytes.Equal(cur, r.keyData):
			p.Files = append(p.Files, operation.FileChange{Path: kp, Action: "replace content"})
		case errors.Is(err, fs.ErrNotExist):
			p.Files = append(p.Files, operation.FileChange{Path: kp, Action: "create"})
		case err != nil:
			return p, err
		}
		for _, k := range r.keys {
			p.Changes = append(p.Changes, operation.Change{Subject: strings.Join(k.Names, ", "), Action: "trust key for this repository", Detail: k.Pretty()})
		}
		p.Warnings = append(p.Warnings, "compare the fingerprint with the one the owner publishes")
	} else if r.check != "" {
		switch s := entry.SignedBy; {
		case strings.HasPrefix(s, "/") && !env.FS.Exists(s):
			return p, fmt.Errorf("the key file %s does not exist", s)
		case s == "" && !entry.Trusted:
			p.Warnings = append(p.Warnings, "no key is tied to this repository; APT accepts any key in its general key ring")
		}
	}
	p.State = operation.Fingerprint(old, r.content, r.check, string(r.keyData))
	return p, nil
}

func (r *repository) Apply(_ context.Context, env *operation.Env) error {
	if r.keyData != nil {
		if err := env.FS.MkdirAll(KeyDir, 0o755); err != nil {
			return err
		}
		if err := env.FS.WriteAtomic(r.p.Entry.SignedBy, r.keyData, fsx.Meta{Mode: 0o644}); err != nil {
			return err
		}
	}
	if r.content == "" {
		return env.FS.Remove(r.file)
	}
	m := fsx.Meta{Mode: 0o644}
	if old, err := env.FS.MetaOf(r.file); err == nil {
		m = old
	}
	return env.FS.WriteAtomic(r.file, []byte(r.content), m)
}

func (r *repository) Verify(ctx context.Context, env *operation.Env) error {
	// Let APT read all its files once: a syntax error would break everything.
	if _, err := (APT{env.Run, env.FS}).out(ctx, "apt-get", "indextargets"); err != nil {
		return fmt.Errorf("APT does not accept the new configuration: %w", aptError(err))
	}
	if r.check == "" {
		return nil
	}
	return checkAlone(ctx, env, r.check, path.Ext(r.file))
}

// checkAlone fetches and verifies the lists of one repository. Others are not
// consulted, so their problems cannot get in the way.
func checkAlone(ctx context.Context, env *operation.Env, content, ext string) error {
	// Not below /var/lib/dast: APT downloads as the user _apt, who must be
	// able to reach the file.
	dir, err := os.MkdirTemp(env.FS.Host("/run"), "dast-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	file := dir + "/check" + ext
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		return err
	}
	_, err = env.Run.Run(ctx, execx.Cmd{Name: "apt-get", Transaction: true, Progress: env.Progress, Args: []string{
		"-o", "Dir::Etc::sourcelist=" + file, "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0",
		"-o", "Acquire::Retries=1", "-o", "Acquire::http::Timeout=30", "-o", "Acquire::https::Timeout=30",
		"-o", "Acquire::AllowInsecureRepositories=false", "-o", "DPkg::Lock::Timeout=30", "--error-on=any", "update"}})
	if err != nil {
		return fmt.Errorf("the repository could not be used: %w", aptError(err))
	}
	return nil
}

func (r *repository) Rollback(_ context.Context, env *operation.Env, ref string) error {
	_, err := env.Backups.Restore(ref)
	return err
}

// --- pins

// PinParams prefers or blocks a version of a package. An empty Pin removes
// the rule.
type PinParams struct {
	Package  string `json:"package"`
	Pin      string `json:"pin,omitempty"`
	Priority int    `json:"priority,omitempty"`
}

var pinRE = regexp.MustCompile(`^(version|release|origin) \S.{0,199}$`)

// PinFile returns the file of a rule. APT ignores files whose names contain
// characters such as "+".
func PinFile(pkg string) string {
	return "/etc/apt/preferences.d/dast-" + strings.NewReplacer("+", "-plus", ":", "_").Replace(pkg) + ".pref"
}

type pin struct{ p PinParams }

func (*pin) ID() string             { return PinID }
func (*pin) Level() operation.Level { return operation.Reversible }

func (x *pin) Validate(ctx context.Context, env *operation.Env) error {
	if x.p.Pin == "" {
		return ValidName(x.p.Package)
	}
	if !pinRE.MatchString(x.p.Pin) || strings.ContainsFunc(x.p.Pin, unicode.IsControl) {
		return errors.New("the rule must start with version, release or origin, for example: version 1.2*")
	}
	if x.p.Priority == 0 || x.p.Priority < -1 || x.p.Priority > 1001 {
		return errors.New("the priority must be -1 to block, or from 1 to 1001")
	}
	pol, err := APT{env.Run, env.FS}.Policies(ctx, x.p.Package)
	if err == nil && pol[x.p.Package].Name == "" {
		err = fmt.Errorf("package %s is not known", x.p.Package)
	}
	return err
}

func (x *pin) content() string {
	return "# Created by DAST\nPackage: " + x.p.Package + "\nPin: " + x.p.Pin + "\nPin-Priority: " + strconv.Itoa(x.p.Priority) + "\n"
}

func (x *pin) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	f := PinFile(x.p.Package)
	p := operation.Plan{Summary: "Set version rule for " + x.p.Package + ": " + x.p.Pin + ", priority " + strconv.Itoa(x.p.Priority)}
	old, err := env.FS.ReadFile(f)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return p, err
	}
	act := "replace content"
	switch {
	case x.p.Pin == "":
		p.Summary, act, p.Nothing = "Remove the version rule for "+x.p.Package, "remove", missing
	case missing:
		act = "create"
	case string(old) == x.content():
		p.Nothing = true
	}
	if x.p.Priority > 1000 {
		p.Warnings = append(p.Warnings, "a priority above 1000 also allows going back to an older version")
	}
	if x.p.Priority == -1 {
		p.Warnings = append(p.Warnings, "matching versions are never installed, including security updates")
	}
	p.Files = []operation.FileChange{{Path: f, Action: act}}
	p.State = operation.Fingerprint(string(old))
	return p, nil
}

func (x *pin) Apply(_ context.Context, env *operation.Env) error {
	if x.p.Pin == "" {
		return env.FS.Remove(PinFile(x.p.Package))
	}
	return env.FS.WriteAtomic(PinFile(x.p.Package), []byte(x.content()), fsx.Meta{Mode: 0o644})
}

func (x *pin) Verify(ctx context.Context, env *operation.Env) error {
	if _, err := (APT{env.Run, env.FS}).out(ctx, "apt-cache", "policy", "--", x.p.Package); err != nil {
		return fmt.Errorf("APT does not accept the rule: %w", aptError(err))
	}
	return nil
}

func (x *pin) Rollback(_ context.Context, env *operation.Env, ref string) error {
	_, err := env.Backups.Restore(ref)
	return err
}

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ChangeID:     operation.Build(func(p ChangeParams) operation.Operation { return NewChange(p) }),
		RefreshID:    operation.Build(func(struct{}) operation.Operation { return refresh{} }),
		RepositoryID: operation.Build(newRepository),
		PinID:        operation.Build(func(p PinParams) operation.Operation { return &pin{p} }),
	}
}
