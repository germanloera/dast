package users

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/validation"
)

// Operation IDs.
const (
	RulesID = "sudo.list"
	RuleID  = "sudo.rule"
)

const ruleDir = "/etc/sudoers.d"

// RuleFile returns the file for the rule of a user, or of a group if who
// starts with "%".
func RuleFile(who string) string {
	if g, ok := strings.CutPrefix(who, "%"); ok {
		return ruleDir + "/dast-group-" + g
	}
	return ruleDir + "/dast-user-" + who
}

// RuleParams allows a user or group to run certain commands as root. DAST
// keeps one file for each of them. Full rights are given through the group
// sudo instead.
type RuleParams struct {
	Who        string   `json:"who"`
	Commands   []string `json:"commands,omitempty"`
	NoPassword bool     `json:"no_password,omitempty"`
	Remove     bool     `json:"remove,omitempty"`
}

// Characters with a meaning in sudoers are refused or escaped.
var commandRE = regexp.MustCompile(`^/[A-Za-z0-9_./+@%-]+( [A-Za-z0-9_./+@%=:,*? -]+)?$`)

type rule struct {
	p       RuleParams
	content string
}

func (*rule) ID() string             { return RuleID }
func (*rule) Level() operation.Level { return operation.Reversible }

func (r *rule) Validate(_ context.Context, env *operation.Env) error {
	if err := validation.Username(strings.TrimPrefix(r.p.Who, "%")); err != nil {
		return err
	}
	if _, err := env.Run.Look("visudo"); err != nil {
		return errors.New("sudo is not installed")
	}
	if r.p.Remove {
		return nil
	}
	db, err := Load(env.FS)
	if err != nil {
		return err
	}
	if g, ok := strings.CutPrefix(r.p.Who, "%"); ok && db.Group(g) == nil || !ok && db.User(r.p.Who) == nil {
		return fmt.Errorf("there is no local user or group %q", r.p.Who)
	}
	if len(r.p.Commands) == 0 || len(r.p.Commands) > 50 {
		return errors.New("name from 1 to 50 commands")
	}
	var cmds []string
	for _, c := range r.p.Commands {
		if !commandRE.MatchString(c) || len(c) > 300 {
			return fmt.Errorf("%q is not a full path, or contains characters that are not supported", c)
		}
		prog, _, _ := strings.Cut(c, " ")
		if err := trusted(env, prog); err != nil {
			return err
		}
		cmds = append(cmds, strings.NewReplacer(",", `\,`, ":", `\:`, "=", `\=`).Replace(c))
	}
	tag := ""
	if r.p.NoPassword {
		tag = "NOPASSWD: "
	}
	r.content = "# Created by DAST\n" + r.p.Who + " ALL=(root) " + tag + strings.Join(cmds, ", ") + "\n"
	return nil
}

// trusted makes sure that only root can replace a program.
func trusted(env *operation.Env, p string) error {
	if err := validation.AbsPath(p); err != nil {
		return err
	}
	st, err := env.FS.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode()&0o111 == 0 {
		return fmt.Errorf("%s is not a program on this computer", p)
	}
	for q := p; ; q = q[:max(strings.LastIndex(q, "/"), 1)] {
		st, err := env.FS.Stat(q)
		if err != nil {
			return err
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		if st.Mode()&0o022 != 0 || env.FS.IsHost() && (!ok || s.Uid != 0) {
			return fmt.Errorf("others than root can change %s, so a rule for it would give away full control", q)
		}
		if q == "/" || strings.LastIndex(q, "/") == 0 {
			return nil
		}
	}
}

func (r *rule) Plan(_ context.Context, env *operation.Env) (operation.Plan, error) {
	f := RuleFile(r.p.Who)
	p := operation.Plan{Summary: "Allow " + r.p.Who + " to run commands as root", Commands: []string{"visudo -c"}}
	old, err := env.FS.ReadFile(f)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing && !env.DryRun {
		return p, err
	}
	act := "replace content"
	switch {
	case r.p.Remove:
		p.Summary, act, p.Nothing = "Remove the sudo rule of "+r.p.Who, "remove", missing
	case missing:
		act = "create"
	case string(old) == r.content:
		p.Nothing = true
	}
	for _, c := range r.p.Commands {
		p.Changes = append(p.Changes, operation.Change{Subject: r.p.Who, Action: "may run as root", Detail: c})
	}
	if !r.p.Remove {
		p.Warnings = append(p.Warnings, "many programs, such as editors and pagers, can start other programs; allowing one of them as root gives full control")
		if r.p.NoPassword {
			p.Warnings = append(p.Warnings, "no password is asked, so any program this user starts can use the rule")
		}
		if strings.ContainsAny(strings.Join(r.p.Commands, ""), "*?") {
			p.Warnings = append(p.Warnings, "* and ? also match spaces and slashes, so they allow more than they seem to")
		}
	}
	p.Files = []operation.FileChange{{Path: f, Action: act}}
	p.State = operation.Fingerprint(string(old), r.content)
	return p, nil
}

func visudo(ctx context.Context, env *operation.Env, args ...string) error {
	r, err := env.Run.Run(ctx, execx.Cmd{Name: "visudo", Args: append([]string{"-c"}, args...)})
	if err != nil && strings.TrimSpace(r.Stdout) != "" {
		err = fmt.Errorf("%w %s", err, strings.TrimSpace(r.Stdout))
	}
	return err
}

func (r *rule) Apply(ctx context.Context, env *operation.Env) error {
	if err := visudo(ctx, env); err != nil {
		return fmt.Errorf("the present sudo configuration has errors; correct them first: %w", err)
	}
	if r.p.Remove {
		return env.FS.Remove(RuleFile(r.p.Who))
	}
	dir, err := os.MkdirTemp(env.FS.Host("/run"), "dast-sudo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(dir+"/rule", []byte(r.content), 0o440); err != nil {
		return err
	}
	if err := visudo(ctx, env, "-f", dir+"/rule"); err != nil {
		return fmt.Errorf("sudo does not accept the rule: %w", err)
	}
	return env.FS.WriteAtomic(RuleFile(r.p.Who), []byte(r.content), fsx.Meta{Mode: 0o440})
}

func (r *rule) Verify(ctx context.Context, env *operation.Env) error {
	if env.FS.Exists(RuleFile(r.p.Who)) == r.p.Remove {
		return errors.New("the rule file is not as requested")
	}
	return visudo(ctx, env)
}

func (r *rule) Rollback(_ context.Context, env *operation.Env, ref string) error {
	_, err := env.Backups.Restore(ref)
	return err
}

// Rule is a sudo rule as listed.
type Rule struct {
	File string `json:"file"`
	Text string `json:"text"`
	// Who is set for rules made by DAST.
	Who string `json:"who,omitempty"`
}

// rules lists sudo rules, which only root can read.
type rules struct{ out []Rule }

func (*rules) ID() string                                                       { return RulesID }
func (*rules) Level() operation.Level                                           { return operation.ReadOnly }
func (*rules) Validate(context.Context, *operation.Env) error                   { return nil }
func (*rules) Plan(context.Context, *operation.Env) (p operation.Plan, _ error) { return }
func (*rules) Verify(context.Context, *operation.Env) error                     { return nil }
func (*rules) Rollback(context.Context, *operation.Env, string) error           { return nil }
func (l *rules) Result() any                                                    { return l.out }
func (l *rules) Apply(_ context.Context, env *operation.Env) error {
	if _, err := env.FS.ReadFile("/etc/sudoers"); err != nil {
		return err
	}
	for _, p := range append([]string{"/etc/sudoers"}, env.FS.Glob(ruleDir+"/*")...) {
		for _, line := range lines(env.FS.ReadString(p)) {
			line = strings.TrimSpace(line)
			f := strings.Fields(line)
			if len(f) < 2 || line[0] == '#' || line[0] == '@' || strings.HasPrefix(line, "Defaults") || strings.HasSuffix(f[0], "_Alias") {
				continue
			}
			r := Rule{File: p, Text: line}
			if p == RuleFile(f[0]) {
				r.Who = f[0]
			}
			l.out = append(l.out, r)
		}
	}
	slices.SortStableFunc(l.out, func(a, b Rule) int { return strings.Compare(b.Who, a.Who) })
	return nil
}
