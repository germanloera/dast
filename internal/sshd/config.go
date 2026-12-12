// Package sshd manages the policies of the OpenSSH server.
//
// DAST writes one file of its own. The first value wins in OpenSSH, so its
// name puts it before the files of other programs.
package sshd

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/validation"
)

// Paths.
const (
	Main = "/etc/ssh/sshd_config"
	Dir  = "/etc/ssh/sshd_config.d"
	File = Dir + "/00-dast.conf"
)

// Keys of the managed settings, as printed by sshd -T.
const (
	RootLogin    = "permitrootlogin"
	PasswordAuth = "passwordauthentication"
	KeyAuth      = "pubkeyauthentication"
	Keyboard     = "kbdinteractiveauthentication"
	MaxTries     = "maxauthtries"
	LoginGrace   = "logingracetime"
	AliveEvery   = "clientaliveinterval"
	IdleTimeout  = "channeltimeout"
	AllowUsers   = "allowusers"
	AllowGroups  = "allowgroups"
)

// Option is a setting that DAST manages.
type Option struct {
	Key, Name, Label, Help string
	Values                 []string // the choices, if there are only a few
	Check                  func(string) error
}

// names accepts a list of user or group names. Patterns are left to experts.
func names(s string) error {
	for _, n := range strings.Fields(s) {
		if err := validation.Username(n); err != nil {
			return err
		}
	}
	return nil
}

// zeroOr allows 0 for "off" besides the range.
func zeroOr(lo, hi int) func(string) error {
	return func(s string) error {
		if s == "0" {
			return nil
		}
		if err := validation.IntRange(lo, hi)(s); err != nil {
			return fmt.Errorf("enter 0 for off, or a whole number from %d to %d", lo, hi)
		}
		return nil
	}
}

var yesNo = []string{"yes", "no"}

// Options lists the managed settings. All values are given in the form that
// Value returns.
var Options = []Option{
	{Key: RootLogin, Name: "PermitRootLogin", Label: "Root login", Values: []string{"no", "prohibit-password", "yes"}, Help: "prohibit-password allows keys only"},
	{Key: PasswordAuth, Name: "PasswordAuthentication", Label: "Password login", Values: yesNo, Help: "without it only keys work, which stops password guessing"},
	{Key: KeyAuth, Name: "PubkeyAuthentication", Label: "Key login", Values: yesNo},
	{Key: MaxTries, Name: "MaxAuthTries", Label: "Attempts per connection", Check: validation.IntRange(2, 20), Help: "every key that a client offers counts as an attempt"},
	{Key: LoginGrace, Name: "LoginGraceTime", Label: "Time to log in", Check: validation.IntRange(10, 600), Help: "seconds until an unfinished login is disconnected"},
	{Key: AliveEvery, Name: "ClientAliveInterval", Label: "Check for dead connections", Check: zeroOr(10, 3600), Help: "seconds between checks; three unanswered ones end the connection; 0 is off"},
	{Key: IdleTimeout, Name: "ChannelTimeout", Label: "Idle timeout", Check: zeroOr(1, 1440), Help: "minutes without any input or output until a session is ended; 0 is off"},
	{Key: AllowUsers, Name: "AllowUsers", Label: "Only these users", Check: names, Help: "names separated by spaces; empty allows everyone"},
	{Key: AllowGroups, Name: "AllowGroups", Label: "Only these groups", Check: names, Help: "names separated by spaces; empty allows everyone"},
}

func option(key string) *Option {
	for i := range Options {
		if Options[i].Key == key {
			return &Options[i]
		}
	}
	return nil
}

// Config is the effective configuration: every keyword with its values.
type Config map[string][]string

var idleRE = regexp.MustCompile(`^session:\*=([0-9]+)([smh]?)$`)

// Value returns a setting in DAST's own form.
func (c Config) Value(key string) string {
	v := strings.Join(c[key], " ")
	switch key {
	case RootLogin:
		if v == "without-password" {
			return "prohibit-password"
		}
	case IdleTimeout:
		if v == "none" {
			return "0"
		}
		if m := idleRE.FindStringSubmatch(v); m != nil {
			n, _ := strconv.Atoi(m[1])
			switch m[2] {
			case "h":
				return strconv.Itoa(n * 60)
			case "m":
				return m[1]
			}
			if n%60 == 0 {
				return strconv.Itoa(n / 60)
			}
		}
	}
	return v
}

// directive is the reverse of Value for the file.
func directive(key, value string) string {
	switch key {
	case IdleTimeout:
		if value == "0" {
			return "none"
		}
		return "session:*=" + value + "m"
	}
	return value
}

func parseConfig(out string) Config {
	c := Config{}
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		if k != "" {
			c[k] = append(c[k], strings.Fields(v)...)
		}
	}
	return c
}

// tool runs sshd, which only root can do completely.
func tool(ctx context.Context, env *operation.Env, args ...string) (string, error) {
	r, err := env.Run.Run(ctx, execx.Cmd{Name: "sshd", Args: args})
	if err != nil && strings.Contains(err.Error(), "privilege separation directory") && !env.DryRun {
		// It is missing until the server has run once. The init script and
		// the unit create it in the same way.
		if merr := env.FS.MkdirAll("/run/sshd", 0o755); merr == nil {
			r, err = env.Run.Run(ctx, execx.Cmd{Name: "sshd", Args: args})
		}
	}
	return r.Stdout, err
}

// Effective returns the configuration that applies to a user, including Match
// blocks, or the general one if user is empty. The address is one reserved for
// examples, so rules for certain networks do not count.
func Effective(ctx context.Context, env *operation.Env, user string) (Config, error) {
	args := []string{"-T"}
	if user != "" {
		args = append(args, "-C", "user="+user+",host=client.invalid,addr=192.0.2.1,laddr=192.0.2.2,lport=22")
	}
	out, err := tool(ctx, env, args...)
	if err != nil {
		return nil, fmt.Errorf("the configuration of the SSH server cannot be read: %w", err)
	}
	c := parseConfig(out)
	if c.Value(KeyAuth) == "" || c.Value(PasswordAuth) == "" {
		return nil, errors.New("unexpected answer from sshd")
	}
	return c, nil
}

const header = "# Written by DAST. Use DAST to change it; manual changes may be refused or lost.\n"

// managed reads DAST's own file.
func managed(env *operation.Env) (map[string]string, error) {
	out := map[string]string{}
	if !env.FS.Exists(File) {
		return out, nil
	}
	b, err := env.FS.ReadFile(File)
	if err != nil {
		return nil, err
	}
	edited := fmt.Errorf("%s was edited by hand; move your own settings to another file there, for example 10-local.conf", File)
	if !strings.HasPrefix(string(b), header) {
		return nil, edited
	}
	for _, l := range strings.Split(strings.TrimPrefix(string(b), header), "\n") {
		k, v, _ := strings.Cut(l, " ")
		if k = strings.ToLower(k); k == "" || k == Keyboard {
			continue
		}
		if option(k) == nil || out[k] != "" {
			return nil, edited
		}
		out[k] = Config{k: strings.Fields(v)}.Value(k)
	}
	if render(out) != string(b) {
		return nil, edited
	}
	return out, nil
}

// render writes the file. Password login also covers the keyboard dialog,
// through which PAM would otherwise still accept passwords.
func render(set map[string]string) string {
	var b strings.Builder
	b.WriteString(header)
	for _, o := range Options {
		v, ok := set[o.Key]
		if !ok || v == "" {
			continue
		}
		fmt.Fprintf(&b, "%s %s\n", o.Name, directive(o.Key, v))
		if o.Key == PasswordAuth && v == "no" {
			b.WriteString("KbdInteractiveAuthentication no\n")
		}
	}
	return b.String()
}

// files lists the configuration in the order in which the server reads it.
func files(env *operation.Env) []string {
	return append(env.FS.Glob(Dir+"/*.conf"), Main)
}

// included tells whether the server reads DAST's file at all.
func included(env *operation.Env) bool {
	for _, l := range strings.Split(env.FS.ReadString(Main), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || !strings.EqualFold(f[0], "include") {
			continue
		}
		for _, g := range f[1:] {
			if !path.IsAbs(g) {
				g = "/etc/ssh/" + g
			}
			if ok, _ := path.Match(g, File); ok {
				return true
			}
		}
	}
	return false
}

// setBy names the other files that set a keyword.
func setBy(env *operation.Env, key string) string {
	var out []string
	for _, p := range files(env) {
		for _, l := range strings.Split(env.FS.ReadString(p), "\n") {
			f := strings.Fields(strings.Replace(l, "=", " ", 1))
			if p != File && len(f) > 1 && strings.EqualFold(f[0], key) && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return "an unknown file"
	}
	return strings.Join(out, ", ")
}
