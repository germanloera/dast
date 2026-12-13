package desktop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/users"
)

// Where login managers keep the session for people who never chose one.
const (
	lightdmConf  = "/etc/lightdm/lightdm.conf.d/90-dast.conf"
	sddmConf     = "/etc/sddm.conf.d/90-dast.conf"
	sddmState    = "/var/lib/sddm/state.conf"
	templateDir  = "/etc/accountsservice/user-templates"
	templateBase = "/usr/share/accountsservice/user-templates"
)

var templates = []string{"standard", "administrator"}

// sddmOption reports whether this SDDM has a setting for the default session.
// Older versions only remember the last one.
func sddmOption(ctx context.Context, env *operation.Env) bool {
	r, err := env.Run.Run(ctx, execx.Cmd{Name: "sddm", Args: []string{"--example-config"}})
	return err == nil && strings.Contains(r.Stdout, "DefaultSession")
}

// defaultFiles returns the files in /etc that hold the default session.
func defaultFiles(env *operation.Env, dm string) []operation.FileChange {
	var paths []string
	switch dm {
	case "lightdm":
		paths = []string{path.Dir(lightdmConf), lightdmConf}
	case "gdm3":
		paths = []string{path.Dir(templateDir), templateDir}
		for _, t := range templates {
			paths = append(paths, templateDir+"/"+t)
		}
	case "sddm":
		// Before its installation nobody knows, so the file is noted in any case.
		if _, err := env.Run.Look("sddm"); err != nil || sddmOption(context.Background(), env) {
			paths = []string{path.Dir(sddmConf), sddmConf}
		}
	}
	var out []operation.FileChange
	for _, p := range paths {
		if st, err := env.FS.Stat(p); err == nil && st.IsDir() {
			continue // exists already
		}
		out = append(out, touched(env.FS, p, "replace content"))
	}
	return out
}

// setKey replaces or adds key=value in a section of an INI file.
func setKey(b []byte, section, key, value string) []byte {
	var out []string
	in, done := false, false
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(b) == 0 {
		lines = nil
	}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			if in && !done {
				out, done = append(out, key+"="+value), true
			}
			in = t == "["+section+"]"
		} else if k, _, ok := strings.Cut(t, "="); ok && in && strings.TrimSpace(k) == key {
			if !done {
				out, done = append(out, key+"="+value), true
			}
			continue
		}
		out = append(out, l)
	}
	if !done {
		if !in {
			out = append(out, "["+section+"]")
		}
		out = append(out, key+"="+value)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

func sessionFile(id, typ string) string {
	if typ == "wayland" {
		return "/usr/share/wayland-sessions/" + id + ".desktop"
	}
	return "/usr/share/xsessions/" + id + ".desktop"
}

const header = "# Written by DAST. Change it under Desktop Environment Manager.\n"

// setDefault sets the session for everybody without a choice of their own.
func setDefault(ctx context.Context, env *operation.Env, dm, id, typ string) error {
	write := func(p, s string) error {
		if err := env.FS.MkdirAll(path.Dir(p), 0o755); err != nil {
			return err
		}
		return env.FS.WriteAtomic(p, []byte(s), fsx.Meta{Mode: 0o644})
	}
	switch dm {
	case "lightdm":
		if err := write(lightdmConf, header+"[Seat:*]\nuser-session="+id+"\n"); err != nil {
			return err
		}
		// The session of whoever came last would go before the default.
		return greeterSession(ctx, env, "")
	case "gdm3":
		for _, t := range templates {
			b, err := env.FS.ReadFile(templateDir + "/" + t)
			if errors.Is(err, fs.ErrNotExist) {
				b, err = env.FS.ReadFile(templateBase + "/" + t)
			}
			if err != nil {
				return err
			}
			if err := write(templateDir+"/"+t, string(setKey(setKey(b, "User", "Session", id), "User", "SessionType", typ))); err != nil {
				return err
			}
		}
		return nil
	case "sddm":
		if sddmOption(ctx, env) {
			return write(sddmConf, header+"[General]\nDefaultSession="+id+".desktop\n")
		}
		return writeState(ctx, env, setKey(readState(env), "Last", "Session", sessionFile(id, typ)))
	}
	return fmt.Errorf("%s has no default session that DAST can set", dm)
}

// clearDefault removes what setDefault wrote.
func clearDefault(ctx context.Context, env *operation.Env, dm string) error {
	switch dm {
	case "lightdm":
		return env.FS.Remove(lightdmConf)
	case "gdm3":
		for _, t := range templates {
			b, err := env.FS.ReadFile(templateDir + "/" + t)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			b = setKey(setKey(b, "User", "Session", ""), "User", "SessionType", "")
			if o, err := env.FS.ReadFile(templateBase + "/" + t); err == nil && bytes.Equal(b, setKey(setKey(o, "User", "Session", ""), "User", "SessionType", "")) {
				if err := env.FS.Remove(templateDir + "/" + t); err != nil { // as it was before
					return err
				}
				continue
			}
			if err := env.FS.WriteAtomic(templateDir+"/"+t, b, fsx.Meta{Mode: 0o644}); err != nil {
				return err
			}
		}
		return nil
	case "sddm":
		if err := env.FS.Remove(sddmConf); err != nil || !env.FS.Exists(sddmState) {
			return err
		}
		return writeState(ctx, env, setKey(readState(env), "Last", "Session", ""))
	}
	return nil
}

func readState(env *operation.Env) []byte {
	b, _ := env.FS.ReadFile(sddmState) // exactly, as it is compared and written back
	return b
}

// writeState changes a file that belongs to the account of SDDM, with no more
// than the rights of that account.
func writeState(ctx context.Context, env *operation.Env, b []byte) error {
	if _, err := env.Run.Run(ctx, execx.Cmd{Name: "runuser", Args: []string{"-u", "sddm", "--", "tee", sddmState}, Stdin: b}); err != nil {
		return err
	}
	if !bytes.Equal(readState(env), b) {
		return errors.New(sddmState + " could not be written")
	}
	return nil
}

// greeterState is where the usual login screen of LightDM remembers the last
// login. If it asks for the name instead of listing people, the session in
// there goes before the choice of the person.
const greeterState = "/var/lib/lightdm/.cache/lightdm-gtk-greeter/state"

// aliasSession stands for whatever is the X session of the system.
const aliasSession = "lightdm-xsession"

// greeterSession changes the session that the login screen of LightDM offers;
// "" lets it use the default.
func greeterSession(ctx context.Context, env *operation.Env, id string) error {
	b, err := env.FS.ReadFile(greeterState)
	if errors.Is(err, fs.ErrNotExist) && (id == "" || !env.FS.Exists(path.Dir(greeterState))) {
		return nil // another login screen, or never used
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return writeGreeter(ctx, env, setKey(b, "greeter", "last-session", id))
}

func writeGreeter(ctx context.Context, env *operation.Env, b []byte) error {
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "runuser", Args: []string{"-u", "lightdm", "--", "tee", greeterState}, Stdin: b})
	return err
}

// asksForName reports whether the login screen of LightDM hides the people.
func asksForName(f fsx.FS) bool {
	hidden := false
	for _, p := range slices.Concat(f.Glob("/usr/share/lightdm/lightdm.conf.d/*.conf"), f.Glob("/etc/lightdm/lightdm.conf.d/*.conf"), []string{"/etc/lightdm/lightdm.conf"}) {
		for _, l := range strings.Split(f.ReadString(p), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && strings.TrimSpace(k) == "greeter-hide-users" {
				hidden = strings.TrimSpace(v) == "true"
			}
		}
	}
	return hidden
}

const nameWarning = "the login screen of this computer asks for the name and does not list people. It then offers the session that was used last, whoever used it, so check the session menu there before the login"

// --- the choice of one person

// userChoice is what AccountsService remembers for a person. GDM and
// LightDM read different fields of it.
type userChoice struct {
	Session  string `json:"session"`
	Type     string `json:"type"`
	XSession string `json:"xsession"`
}

func (c userChoice) name() string {
	if c.Session != "" {
		return c.Session
	}
	return c.XSession
}

const (
	accounts = "org.freedesktop.Accounts"
	person   = "org.freedesktop.Accounts.User"
)

func busctl(ctx context.Context, run execx.Runner, args ...string) (string, error) {
	r, err := run.Run(ctx, execx.Cmd{Name: "busctl", Args: append([]string{"--system", "--no-pager"}, args...), Timeout: 30 * time.Second})
	return strings.TrimSpace(r.Stdout), err
}

// text takes the string out of an answer such as `s "xfce"`.
func text(answer string) string {
	if _, v, ok := strings.Cut(answer, " "); ok {
		return strings.Trim(v, `"`)
	}
	return ""
}

func accountOf(ctx context.Context, run execx.Runner, user string) (string, error) {
	s, err := busctl(ctx, run, "call", accounts, "/org/freedesktop/Accounts", accounts, "FindUserByName", "s", user)
	if err != nil {
		return "", fmt.Errorf("the choice of %s cannot be read: %w", user, err)
	}
	p := text(s)
	if !strings.HasPrefix(p, "/org/freedesktop/Accounts/User") {
		return "", fmt.Errorf("unexpected answer about %s: %q", user, s)
	}
	return p, nil
}

func getChoice(ctx context.Context, run execx.Runner, user string) (c userChoice, err error) {
	p, err := accountOf(ctx, run, user)
	if err != nil {
		return c, err
	}
	for k, to := range map[string]*string{"Session": &c.Session, "SessionType": &c.Type, "XSession": &c.XSession} {
		s, err := busctl(ctx, run, "get-property", accounts, p, person, k)
		if err != nil {
			return c, err
		}
		*to = text(s)
	}
	return c, nil
}

func setChoice(ctx context.Context, run execx.Runner, user string, c userChoice) error {
	p, err := accountOf(ctx, run, user)
	if err != nil {
		return err
	}
	// Session comes last: setting XSession can change it as well.
	for _, x := range [][2]string{{"SetXSession", c.XSession}, {"SetSessionType", c.Type}, {"SetSession", c.Session}} {
		if _, err := busctl(ctx, run, "call", accounts, p, person, x[0], "s", x[1]); err != nil {
			return err
		}
	}
	got, err := getChoice(ctx, run, user)
	if err == nil && got != c {
		err = fmt.Errorf("the choice of %s is %+v instead of %+v", user, got, c)
	}
	return err
}

// ChoiceOf returns the session that a person gets, or "" if there is none of
// their own.
func ChoiceOf(ctx context.Context, run execx.Runner, user string) (session, typ string, err error) {
	c, err := getChoice(ctx, run, user)
	return c.name(), c.Type, err
}

// selectable checks whether dm can start a session.
func selectable(v View, dm ManagerStatus, id, typ string) error {
	x, err := v.Session(id, typ)
	switch {
	case err != nil:
		return err
	case !x.Usable:
		return fmt.Errorf("the session %s cannot be started: %s", x.Name, x.Problem)
	case !dm.Manager.Sessions:
		return fmt.Errorf("DAST does not know how %s stores the default session; choose it on the login screen", dm.Label)
	}
	// LightDM knows sessions only by name and takes the X11 one.
	if first, _ := v.Session(id, "x11"); dm.Name == "lightdm" && typ == "wayland" && first.ID == id {
		return fmt.Errorf("LightDM cannot tell the two sessions named %s apart and would start the one for X11", id)
	}
	return nil
}

func knownUser(env *operation.Env, name string) error {
	db, err := users.Load(env.FS)
	if err != nil {
		return err
	}
	for _, u := range db.Users {
		if u.Name == name && !u.System {
			return nil
		}
	}
	return fmt.Errorf("there is no person with the account %q", name)
}

// DefaultParams sets the session for everybody, or for one person. An empty
// session removes the setting.
type DefaultParams struct {
	User    string `json:"user,omitempty"`
	Session string `json:"session"`
	Type    string `json:"type"`
}

type setting struct {
	p      DefaultParams
	view   View
	dm     ManagerStatus
	choice userChoice
	state  []byte // of SDDM
	byFile bool
}

func (*setting) ID() string             { return DefaultID }
func (*setting) Level() operation.Level { return operation.Reversible }

func (o *setting) Validate(ctx context.Context, env *operation.Env) (err error) {
	if o.view, err = Read(ctx, env.Run, env.FS); err != nil {
		return err
	}
	var ok bool
	if o.dm, ok = o.view.Default(); !ok {
		return errors.New("there is no graphical login manager that could start a session")
	}
	if o.p.Session != "" {
		if err := selectable(o.view, o.dm, o.p.Session, o.p.Type); err != nil {
			return err
		}
	}
	if o.p.User == "" {
		if src := o.view.DefaultSource; o.dm.Name == "sddm" && strings.HasPrefix(src, "/etc/") && src != sddmConf {
			return fmt.Errorf("%s sets the session %s there, for a person who is logged in automatically or for everybody. Change it there", src, o.view.DefaultSession)
		}
		return nil
	}
	if err := knownUser(env, o.p.User); err != nil {
		return err
	}
	if o.dm.Name == "sddm" {
		return errors.New("SDDM remembers only one last session for all people, not one for each")
	}
	o.choice, err = getChoice(ctx, env.Run, o.p.User)
	return err
}

func (o *setting) want() userChoice {
	return userChoice{Session: o.p.Session, Type: o.p.Type, XSession: o.p.Session}
}

func (o *setting) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	name := o.p.Session
	if x, err := o.view.Session(o.p.Session, o.p.Type); err == nil {
		name = fmt.Sprintf("%s (%s, %s)", x.Name, x.ID, x.Type)
	}
	if o.p.User != "" {
		p := operation.Plan{Summary: fmt.Sprintf("Start %s after the next login of %s", name, o.p.User), State: operation.Fingerprint(fmt.Sprint(o.choice), o.dm.Name),
			Changes: []operation.Change{{Subject: "session of " + o.p.User, Action: "change", Detail: orNothing(o.choice.name()) + " -> " + orNothing(o.p.Session)}},
			Undo:    "the present choice returns", Nothing: o.choice == o.want()}
		if o.p.Session == "" {
			p.Summary = fmt.Sprintf("Remove the choice of %s, so that the default for everybody counts", o.p.User)
		}
		if o.dm.Name == "lightdm" && asksForName(env.FS) {
			p.Warnings = append(p.Warnings, nameWarning)
		}
		return p, nil
	}
	p := operation.Plan{Summary: "Default desktop for everybody without a choice of their own: " + name}
	if o.p.Session == "" {
		p.Summary = "Remove the default session; " + o.dm.Label + " then decides"
	}
	o.state = readState(env)
	p.Files = defaultFiles(env, o.dm.Name)
	p.Nothing = o.view.DefaultSession == o.p.Session
	p.State = operation.Fingerprint(o.view.DefaultSession, o.view.DefaultSource, o.dm.Name, string(o.state))
	p.Changes = []operation.Change{{Subject: "default session in " + o.dm.Label, Action: "change", Detail: orNothing(o.view.DefaultSession) + " -> " + orNothing(o.p.Session)}}
	if o.byFile = len(p.Files) > 0; !o.byFile {
		p.Undo = "the present session returns"
		p.Warnings = append(p.Warnings, "this version of SDDM has no setting for a default. It offers the session that was used last, so every login with another one changes it again")
	} else {
		p.Warnings = append(p.Warnings, "people who already chose a session on the login screen keep it")
	}
	if o.dm.Name == "lightdm" && asksForName(env.FS) {
		p.Warnings = append(p.Warnings, nameWarning)
	}
	return p, nil
}

func (o *setting) Apply(ctx context.Context, env *operation.Env) error {
	switch {
	case o.p.User != "":
		return setChoice(ctx, env.Run, o.p.User, o.want())
	case o.p.Session == "":
		return clearDefault(ctx, env, o.dm.Name)
	}
	return setDefault(ctx, env, o.dm.Name, o.p.Session, o.p.Type)
}

func (o *setting) Verify(ctx context.Context, env *operation.Env) error {
	if o.p.User != "" {
		c, err := getChoice(ctx, env.Run, o.p.User)
		if err == nil && c != o.want() {
			err = fmt.Errorf("the choice is %s", orNothing(c.name()))
		}
		return err
	}
	v, err := Read(ctx, env.Run, env.FS)
	if err == nil && o.p.Session != "" && v.DefaultSession != o.p.Session {
		err = fmt.Errorf("%s still sets %s", v.DefaultSource, v.DefaultSession)
	}
	return err
}

func (o *setting) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	if o.p.User != "" {
		return setChoice(ctx, env.Run, o.p.User, o.choice)
	}
	if ref != "" {
		_, err := env.Backups.Restore(ref)
		return err
	}
	return writeState(ctx, env, o.state)
}

// VerifyUndo implements operation.UndoVerifier.
func (o *setting) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if o.p.User != "" {
		c, err := getChoice(ctx, env.Run, o.p.User)
		if err == nil && c != o.choice {
			err = errors.New("the choice did not return")
		}
		return err
	}
	if !bytes.Equal(readState(env), o.state) {
		return errors.New("the state of SDDM did not return")
	}
	return nil
}

// People returns the accounts that can have a choice of their own.
func People(f fsx.FS) ([]string, error) {
	db, err := users.Load(f)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, u := range db.Users {
		if !u.System {
			out = append(out, u.Name)
		}
	}
	slices.Sort(out)
	return out, nil
}
