package app

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/remote"
	"github.com/germanloera/dast/internal/sshkeys"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

const remoteTimeout = 2 * time.Minute

func (a *App) hosts() remote.Hosts { return remote.Hosts{FS: a.Host.FS, Dir: a.keyDir()} }
func (a *App) book() remote.Book {
	return remote.Book{FS: a.Host.FS, Path: path.Join(path.Dir(a.UserPath), "servers.json")}
}

// online runs f while a notice is shown and reports its error.
func online[T any](a *App, text string, f func(context.Context) (T, error)) (v T, ok bool) {
	var err error
	a.UI.Busy(text, func() {
		ctx, cancel := context.WithTimeout(context.Background(), remoteTimeout)
		defer cancel()
		v, err = f(ctx)
	})
	if err != nil {
		a.Log.Warn(strings.ToLower(text)+" failed", "category", logging.Security, "error", err)
		a.message("Not possible", err.Error())
	}
	return v, err == nil
}

func (a *App) servers() {
	if a.Home == "" || a.UserPath == "" {
		a.message("Not available", "Your home directory is not known.")
		return
	}
	for {
		l, ok := load(a, "Reading", func(context.Context) ([]remote.Server, error) { return a.book().Load() })
		if !ok {
			return
		}
		items := []ui.Item{{Label: "Deploy SSH Public Key", Detail: "log in to a server with a key instead of a password"}, {Label: "Add a server"}}
		for _, s := range l {
			d := s.String()
			if !s.Last.IsZero() {
				d += "  last " + s.Last.Local().Format("2006-01-02 15:04")
			}
			items = append(items, ui.Item{Label: s.Alias, Detail: d})
		}
		n, ok := a.UI.Menu("Servers", "Other computers that you reach through SSH. Passwords are never stored.", items, "Back")
		if !ok {
			return
		}
		switch n {
		case 0:
			if s, ok := a.askServer(remote.Server{Port: 22}, false); ok {
				a.deploy(s, false)
			}
		case 1:
			if s, ok := a.askServer(remote.Server{Port: 22}, true); ok {
				a.saveServer("", s)
			}
		default:
			a.oneServer(l[n-2])
		}
	}
}

// askServer edits a profile, or only the address if named is false.
func (a *App) askServer(s remote.Server, named bool) (remote.Server, bool) {
	target := ""
	if s.Host != "" {
		target = s.User + "@" + s.Host
	}
	f := []ui.Field{
		{Label: "User and server", Value: target, Help: "for example ana@192.168.1.100", Check: func(v string) error { _, _, err := remote.ParseTarget(v); return err }},
		{Label: "SSH port", Value: strconv.Itoa(s.Port), Check: validation.Port},
	}
	if named {
		keys := []string{"none"}
		l, ok := a.localKeys()
		if !ok {
			return s, false
		}
		have := s.Key == ""
		for _, k := range l {
			if k.Private {
				keys, have = append(keys, k.Path), have || k.Path == s.Key
			}
		}
		if !have {
			keys = append(keys, s.Key)
		}
		now := s.Key
		if now == "" {
			now = "none"
		}
		f = append(f, ui.Field{Label: "Name", Value: s.Alias, Help: "as you want to see it in the list; empty uses the server"}, ui.Field{Label: "Key", Value: now, Options: keys})
	}
	v, ok := a.UI.Form("Server", "", f)
	if !ok {
		return s, false
	}
	s.User, s.Host, _ = remote.ParseTarget(v[0]) // checked by the form
	s.Port, _ = strconv.Atoi(v[1])
	if s.Alias == "" {
		s.Alias = s.Host
	}
	if named {
		if s.Alias = strings.TrimSpace(v[2]); s.Alias == "" {
			s.Alias = s.Host
		}
		if s.Key = v[3]; s.Key == "none" {
			s.Key = ""
		}
	}
	if err := s.Validate(); err != nil {
		a.message("Not accepted", err.Error())
		return s, false
	}
	return s, true
}

func (a *App) saveServer(old string, s remote.Server) bool {
	if a.DryRun {
		a.message("Dry run", "The profile "+s.Alias+" would be saved in "+a.book().Path+".")
		return false
	}
	if err := a.book().Put(old, s); err != nil {
		a.message("Not saved", err.Error())
		return false
	}
	return true
}

func (a *App) oneServer(s remote.Server) {
	for {
		var b ui.Block
		b.Add("Address", "%s", s)
		b.Add("Fingerprint", "%s", orDash(s.Fingerprint))
		b.Add("Key", "%s", orDash(s.Key))
		last := "-"
		if !s.Last.IsZero() {
			last = s.Last.Local().Format("2006-01-02 15:04:05")
		}
		b.Add("Last connection", "%s", last)
		n, ok := a.UI.Menu(s.Alias, s.String(), []ui.Item{{Label: "Details"}, {Label: "Test the connection"}, {Label: "Deploy SSH Public Key"},
			{Label: "Keys on the server", Detail: "see and remove"}, {Label: "Change"}, {Label: "Remove from this list", Detail: "changes nothing on the server"}}, "Back")
		if !ok {
			return
		}
		switch n {
		case 0:
			a.UI.Show(ui.Document{Title: s.Alias, Blocks: []ui.Block{b}})
		case 1:
			if c, ok := a.connect(&s, true); ok {
				c.Close()
				a.message("Connection works", "The identity of "+s.Host+" was checked and the login as "+s.User+" succeeded.")
			}
		case 2:
			s = a.deploy(s, true)
		case 3:
			a.serverKeys(&s)
		case 4:
			if x, ok := a.askServer(s, true); ok {
				if x.Address() != s.Address() {
					x.Fingerprint, x.Last = "", time.Time{}
				}
				if a.saveServer(s.Alias, x) {
					s = x
				}
			}
		case 5:
			if a.own("Remove "+s.Alias+" from the list of servers", "Remove", "", nil, func() error { return a.book().Remove(s.Alias) }) {
				return
			}
		}
	}
}

// identify makes sure that the server is the one the user means.
func (a *App) identify(s *remote.Server) bool {
	id, ok := online(a, "Asking "+s.Host+" for its identity", func(ctx context.Context) (remote.Identity, error) { return a.hosts().Identify(ctx, *s) })
	if !ok {
		return false
	}
	var b ui.Block
	b.Add("Server", "%s", id.Address)
	b.Add("Fingerprint now", "%s %s", id.Key.Type(), id.Fingerprint)
	title, phrase := "First contact with this server", ""
	switch id.State {
	case remote.Known:
		s.Fingerprint = id.Fingerprint
		return true
	case remote.Revoked:
		a.message("Connection refused", "The key of "+id.Address+" is marked as revoked: "+id.Fingerprint+".", "It may be an impostor. Nothing was sent to it.")
		return false
	case remote.New:
		if s.Fingerprint != "" && s.Fingerprint == id.Fingerprint {
			b.Notes = append(b.Notes, "this is the fingerprint stored in your profile")
		} else if s.Fingerprint != "" {
			b.Add("In your profile", "%s", s.Fingerprint)
			title, phrase = "WARNING: the identity of this server has changed", "TRUST "+s.Host
		}
	case remote.Changed:
		for _, k := range id.Known {
			b.Add("Fingerprint before", "%s", k)
		}
		title, phrase = "WARNING: the identity of this server has changed", "TRUST "+s.Host
	}
	if phrase != "" {
		a.Log.Warn("the identity of a server changed", "category", logging.Security, "server", id.Address, "fingerprint", id.Fingerprint)
		b.Notes = append(b.Notes, "this happens after a new installation of the server, but also when somebody intercepts the connection to steal your password",
			"continue only if you know the reason and the new fingerprint is confirmed")
	}
	b.Notes = append(b.Notes, "compare the fingerprint with the server itself or its administrator. At its console: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
	doc := ui.Document{Title: title, Blocks: []ui.Block{b}}
	if a.DryRun {
		a.UI.Show(doc)
		return false
	}
	if _, ok := a.UI.Confirm(doc, "Trust this server", phrase); !ok {
		return false
	}
	if err := a.hosts().Trust(id); err != nil {
		a.message("Not done", err.Error())
		return false
	}
	a.Log.Info("server trusted", "category", logging.Security, "server", id.Address, "fingerprint", id.Fingerprint, "replaced", phrase != "")
	s.Fingerprint = id.Fingerprint
	return true
}

// signer opens a private key, asking for the passphrase as often as needed.
func (a *App) signer(k sshkeys.Key) (ssh.Signer, bool) {
	for {
		pass, ok := a.passphrase(k)
		if !ok {
			return nil, false
		}
		s, err := sshkeys.Signer(a.Host.FS, k.Path, pass)
		if err == nil {
			return s, true
		}
		if errors.Is(err, sshkeys.ErrPassphrase) && !k.Encrypted {
			k.Encrypted = true // an old format that does not tell in advance
			continue
		}
		a.message("Not accepted", err.Error())
		if !errors.Is(err, sshkeys.ErrPassphrase) {
			return nil, false
		}
	}
}

// connect checks the identity, asks how to log in, and logs in.
func (a *App) connect(s *remote.Server, saved bool) (*remote.Client, bool) {
	if !a.identify(s) {
		return nil, false
	}
	if a.DryRun {
		a.message("Dry run", "The server is known. DAST would now log in as "+s.User+".")
		return nil, false
	}
	c, _, ok := a.login(s, saved, nil)
	return c, ok
}

// used is a way to log in that worked for another server just before.
type used struct {
	label string
	auth  remote.Auth
}

// login asks how to log in to a server whose identity was checked, and does it.
func (a *App) login(s *remote.Server, saved bool, before *used) (*remote.Client, *used, bool) {
	keys, ok := a.localKeys()
	if !ok {
		return nil, nil, false
	}
	var items []ui.Item
	var auth []func() (remote.Auth, bool)
	add := func(first bool, label, detail string, f func() (remote.Auth, bool)) {
		if first {
			items, auth = append([]ui.Item{{Label: label, Detail: detail}}, items...), append([]func() (remote.Auth, bool){f}, auth...)
		} else {
			items, auth = append(items, ui.Item{Label: label, Detail: detail}), append(auth, f)
		}
	}
	add(false, "Password", "not stored", func() (remote.Auth, bool) {
		v, ok := a.UI.Form("Password of "+s.String(), "", []ui.Field{{Label: "Password", Secret: true}})
		if !ok || v[0] == "" {
			return remote.Auth{}, false
		}
		return remote.Auth{Password: v[0]}, true
	})
	for _, k := range keys {
		if k.Private {
			add(k.Path == s.Key, "Key "+k.Name(), k.Comment, func() (remote.Auth, bool) {
				x, ok := a.signer(k)
				return remote.Auth{Signer: x}, ok
			})
		}
	}
	if remote.HasAgent() {
		add(false, "Keys of the ssh-agent", "already unlocked in this session", func() (remote.Auth, bool) { return remote.Auth{Agent: true}, true })
	}
	if before != nil {
		add(true, before.label, "the same as for the server before", func() (remote.Auth, bool) { return before.auth, true })
	}
	n, ok := a.UI.Menu("How do you log in to "+s.String()+"?", "", items, "Cancel")
	if !ok {
		return nil, nil, false
	}
	x, ok := auth[n]()
	if !ok {
		return nil, nil, false
	}
	c, ok := online(a, "Logging in to "+s.Host, func(ctx context.Context) (*remote.Client, error) { return a.hosts().Connect(ctx, *s, x) })
	if ok {
		a.Log.Info("logged in to a server", "category", logging.Security, "server", s.String())
		a.seen(s, saved && !a.DryRun)
	}
	return c, &used{items[n].Label, x}, ok
}

// seen notes a successful connection in the profile.
func (a *App) seen(s *remote.Server, saved bool) {
	s.Last = time.Now().UTC().Truncate(time.Second)
	if !saved {
		return
	}
	if err := a.book().Put(s.Alias, *s); err != nil {
		a.message("Please note", "The date of the connection was not saved: "+err.Error())
	}
}

// deploy installs a public key on a server and proves that it works.
func (a *App) deploy(s remote.Server, saved bool) remote.Server {
	all, ok := a.localKeys()
	if !ok {
		return s
	}
	var keys []sshkeys.Key
	var items []ui.Item
	for _, k := range all {
		if k.Line != "" {
			d := strings.TrimPrefix(k.Type, "ssh-") + "  " + k.Comment
			if !k.Private {
				d += "  (public key only, cannot be tested)"
			}
			keys, items = append(keys, k), append(items, ui.Item{Label: k.Name(), Detail: d})
		}
	}
	if len(keys) == 0 {
		a.message("Cannot continue", errNoKey.Error())
		return s
	}
	n, ok := a.UI.Menu("Which key shall open "+s.String()+"?", "Only the public key is sent.", items, "Cancel")
	if !ok {
		return s
	}
	k := keys[n]
	c, ok := a.connect(&s, saved)
	if !ok {
		return s
	}
	defer c.Close()
	var b ui.Block
	b.Add("Action", "let the key log in as %s on %s", s.User, s.Host)
	b.Add("Key", "%s", k.Line)
	b.Add("File there", "~/.ssh/authorized_keys. One line is added; existing lines stay")
	b.Add("Permissions", "new files are private; from existing ones only write access for others is removed")
	if _, ok := a.UI.Confirm(ui.Document{Title: "Please confirm", Blocks: []ui.Block{b}}, "Install the key", ""); !ok {
		return s
	}
	r, ok := online(a, "Installing the key", func(ctx context.Context) (remote.Installed, error) { return c.Install(ctx, k.Line) })
	if !ok {
		return s
	}
	a.Log.Info("public key installed on a server", "category", logging.Security, "server", s.String(), "fingerprint", k.Fingerprint, "already", r.Already)
	title, res := "Done", ui.Block{}
	res.Add("Server", "%s, identity checked", s)
	installed := "added and found again in the file"
	if r.Already {
		installed = "was there already, nothing was added"
	}
	if r.Limited {
		installed += ", but with limits set on the server"
	}
	res.Add("Key", "%s", installed)
	tested, works := "not tested, because the private key is not on this computer", false
	if k.Private {
		tested = "not tested, because the key was not unlocked"
		if x, ok := a.signer(k); ok {
			var err error
			a.UI.Busy("Testing a new login with this key only", func() {
				ctx, cancel := context.WithTimeout(context.Background(), remoteTimeout)
				defer cancel()
				err = a.hosts().Try(ctx, s, x)
			})
			if works = err == nil; works {
				tested = "a new connection with only this key works"
			} else {
				title, tested = "Installed, but the key does not work", "FAILED: "+err.Error()
				res.Notes = append(res.Notes, "possible reasons: keys are switched off on the server, it reads another file, or others can write to the home directory there",
					"go on using your present way to log in")
			}
		}
	}
	res.Add("Login", "%s", tested)
	a.UI.Show(ui.Document{Title: title, Blocks: []ui.Block{res}})
	if !works {
		return s
	}
	s.Key = k.Path
	if saved {
		a.saveServer(s.Alias, s)
	} else if n, ok := a.UI.Menu("Remember this server?", "The address, the fingerprint and the name of the key are stored, no password.", []ui.Item{{Label: "Save as " + s.Alias}}, "No"); ok && n == 0 {
		a.saveServer("", s)
	}
	return s
}

func (a *App) serverKeys(s *remote.Server) {
	c, ok := a.connect(s, true)
	if !ok {
		return
	}
	defer c.Close()
	for {
		l, ok := online(a, "Reading the keys", c.Keys)
		if !ok {
			return
		}
		items := make([]ui.Item, len(l))
		for i, e := range l {
			items[i] = ui.Item{Label: orDash(e.Comment), Detail: e.Fingerprint}
			if e.Fingerprint == c.KeyInUse {
				items[i].Detail += "  in use now"
			}
		}
		n, ok := a.UI.Menu("Keys on "+s.Alias, fmt.Sprintf("%d keys open %s. Choose one to remove it.", len(l), s), items, "Back")
		if !ok {
			return
		}
		e := l[n]
		facts := []string{"Comment", orDash(e.Comment), "Fingerprint", e.Fingerprint, "Limits", orDash(strings.Join(e.Options, " "))}
		if len(l) == 1 {
			facts = append(facts, "Warning", "this is the last key on the server. Make sure that you can log in with a password")
		}
		a.own("Remove a key from "+s.String(), "Remove", "", facts, func() error {
			ctx, cancel := context.WithTimeout(context.Background(), remoteTimeout)
			defer cancel()
			return c.Uninstall(ctx, e.Fingerprint)
		})
	}
}
