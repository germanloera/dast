package app

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/sshkeys"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

func (a *App) keyDir() string { return path.Join(a.Home, ".ssh") }

// own changes something that belongs to the user, without administrator
// rights. Facts are label and text in turn.
func (a *App) own(summary, action, phrase string, facts []string, f func() error) bool {
	b := ui.Block{}
	b.Add("Action", "%s", summary)
	for i := 0; i+1 < len(facts); i += 2 {
		b.Add(facts[i], "%s", facts[i+1])
	}
	doc := ui.Document{Title: "Please confirm", Blocks: []ui.Block{b}}
	if a.DryRun {
		doc.Title = "Dry run - this would happen"
		a.UI.Show(doc)
		return false
	}
	if _, ok := a.UI.Confirm(doc, action, phrase); !ok {
		return false
	}
	var err error
	a.UI.Busy("Working", func() { err = f() })
	if err != nil {
		a.Log.Error("failed: "+summary, "category", logging.Security, "error", err)
		a.message("Not done", err.Error())
		return false
	}
	a.Log.Info(summary, "category", logging.Security)
	return true
}

// passphrase asks for the passphrase of a key, if it has one.
func (a *App) passphrase(k sshkeys.Key) (string, bool) {
	if !k.Encrypted {
		return "", true
	}
	v, ok := a.UI.Form("Passphrase of "+k.Name(), "", []ui.Field{{Label: "Passphrase", Secret: true}})
	if !ok {
		return "", false
	}
	return v[0], true
}

func (a *App) localKeys() ([]sshkeys.Key, bool) {
	return load(a, "Reading", func(context.Context) ([]sshkeys.Key, error) { return sshkeys.List(a.Host.FS, a.keyDir()) })
}

func (a *App) keys() {
	if a.Home == "" {
		a.message("Not available", "Your home directory is not known.")
		return
	}
	for {
		keys, ok := a.localKeys()
		if !ok {
			return
		}
		items := []ui.Item{{Label: "Generate a key pair", Detail: "Ed25519"}, {Label: "Import a public key"}, {Label: "Who may log in to this account", Detail: "authorized_keys"}}
		for _, k := range keys {
			d := strings.TrimPrefix(k.Type, "ssh-")
			switch {
			case !k.Private:
				d += ", public key only"
			case k.Encrypted:
				d += ", with passphrase"
			case k.Type == "":
				d = "private key in an unknown format"
			default:
				d += ", WITHOUT passphrase"
			}
			if k.Comment != "" {
				d += "  " + k.Comment
			}
			if k.Problem != "" {
				d = "! " + k.Problem
			}
			items = append(items, ui.Item{Label: k.Name(), Detail: d})
		}
		n, ok := a.UI.Menu("SSH Keys", "Keys of "+a.User+" in "+a.keyDir()+".", items, "Back")
		if !ok {
			return
		}
		switch n {
		case 0:
			a.generateKey()
		case 1:
			a.importKey()
		case 2:
			a.authorizedKeys()
		default:
			a.oneKey(keys[n-3])
		}
	}
}

func (a *App) generateKey() {
	name := "id_ed25519"
	if _, err := a.Host.FS.Lstat(path.Join(a.keyDir(), name)); err == nil {
		name = ""
	}
	v, ok := a.UI.Form("Generate a key pair", "", []ui.Field{
		{Label: "File name", Value: name, Check: sshkeys.CheckName},
		{Label: "Directory", Value: a.keyDir(), Check: validation.AbsPath},
		{Label: "Comment", Value: a.User, Help: "helps to recognise the key on servers; everyone there can read it", Check: sshkeys.CheckComment},
	})
	if !ok {
		return
	}
	p := path.Join(v[1], v[0])
	pass, ok := a.secret("Protect "+v[0], "Passphrase", fmt.Sprintf("at least %d characters. Leave empty for none: then everyone who gets the file can use the key", sshkeys.MinPassphrase), sshkeys.CheckPassphrase)
	if !ok {
		return
	}
	protect := "with a passphrase. It cannot be recovered if you forget it"
	if pass[0] == "" {
		protect = "NOT with a passphrase"
	}
	var k sshkeys.Key
	if a.own("Generate the key pair "+p, "Generate", "", []string{"Private key", p + ", readable only by you", "Public key", p + ".pub", "Protected", protect}, func() (err error) {
		k, err = sshkeys.Generate(a.Host.FS, p, v[2], pass[0])
		return
	}) {
		a.message("Done", "The key pair was created and read back.", "Fingerprint: "+k.Fingerprint, "The public key "+p+".pub may be given to anyone. Keep the private key "+p+" to yourself.")
	}
}

func (a *App) importKey() {
	v, ok := a.UI.Form("Import a public key", "Paste the line from the .pub file, or name the file.", []ui.Field{
		{Label: "Public key or file", Check: func(s string) error {
			_, err := a.publicKey(s)
			return err
		}},
		{Label: "File name", Help: "the key is saved under this name with .pub", Check: sshkeys.CheckName},
	})
	if !ok {
		return
	}
	line, err := a.publicKey(v[0])
	if err != nil {
		a.message("Not done", err.Error())
		return
	}
	p := path.Join(a.keyDir(), v[1]+".pub")
	a.own("Save the public key as "+p, "Save", "", []string{"Key", line}, func() error {
		_, err := sshkeys.Import(a.Host.FS, a.keyDir(), v[1], line)
		return err
	})
}

// publicKey accepts a key or the path of a file that holds one.
func (a *App) publicKey(s string) (string, error) {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/") {
		if rest, ok := strings.CutPrefix(s, "~/"); ok {
			s = path.Join(a.Home, rest)
		}
		b, err := a.Host.FS.ReadFile(s)
		if err != nil {
			return "", err
		}
		s = string(b)
	}
	k, comment, err := sshkeys.ParsePublic(s)
	if err != nil {
		return "", err
	}
	return sshkeys.Line(k, comment), nil
}

func (a *App) oneKey(k sshkeys.Key) {
	var b ui.Block
	b.Add("File", "%s", k.Path)
	b.Add("Type", "%s", orDash(k.Type))
	b.Add("Fingerprint", "%s", orDash(k.Fingerprint))
	b.Add("Comment", "%s", orDash(k.Comment))
	b.Add("Private key", "%s", map[bool]string{true: "here", false: "not here"}[k.Private])
	if k.Private {
		b.Add("Passphrase", "%s", map[bool]string{true: "yes", false: "none, or not known for this format"}[k.Encrypted])
	}
	if k.Problem != "" {
		b.Add("Problem", "%s", k.Problem)
	}
	items := []ui.Item{{Label: "Details"}}
	act := []func(){func() {
		a.UI.Show(ui.Document{Title: k.Name(), Blocks: []ui.Block{b, {Heading: "Public key", Facts: []ui.Fact{{Value: orDash(k.Line)}}}}})
	}}
	add := func(label, detail string, f func()) {
		items, act = append(items, ui.Item{Label: label, Detail: detail}), append(act, f)
	}
	if k.Line != "" {
		add("Save the public key to a file", "to hand it on", func() {
			a.exportKey("public", a.Home+"/"+k.Name()+".pub", "", func(to string) error { return sshkeys.ExportPublic(a.Host.FS, k, to) })
		})
		add("Allow it to log in to this account", "", func() { a.authorize(k.Line) })
	}
	if k.Public {
		add("Change the comment", "", func() { a.commentKey(k) })
	}
	if k.Private {
		add("Copy the private key to a file", "only for backups or another computer of yours", func() {
			warn := "whoever gets this file can log in as you"
			if !k.Encrypted {
				warn += ", because it has no passphrase"
			}
			a.exportKey("PRIVATE", a.Home+"/"+k.Name()+".private", warn, func(to string) error { return sshkeys.ExportPrivate(a.Host.FS, k, to) })
		})
	}
	add("Delete", "", func() { a.deleteKey(k) })
	n, ok := a.UI.Menu("Key "+k.Name(), "", items, "Back")
	if ok {
		act[n]()
	}
}

func (a *App) exportKey(kind, to, warn string, f func(string) error) {
	v, ok := a.UI.Form("Save the "+kind+" key", "", []ui.Field{{Label: "New file", Value: to, Check: validation.AbsPath}})
	if !ok {
		return
	}
	facts, phrase := []string(nil), ""
	if warn != "" {
		facts, phrase = []string{"Warning", warn}, "EXPORT"
	}
	if a.own("Copy the "+kind+" key to "+v[0], "Copy", phrase, facts, func() error { return f(v[0]) }) {
		a.message("Done", "Saved as "+v[0]+".")
	}
}

func (a *App) commentKey(k sshkeys.Key) {
	v, ok := a.UI.Form("Change the comment", "", []ui.Field{{Label: "Comment", Value: k.Comment, Check: sshkeys.CheckComment}})
	if !ok || v[0] == k.Comment {
		return
	}
	pass, ok := a.passphrase(k)
	if !ok {
		return
	}
	a.own("Change the comment of "+k.Name()+" to \""+v[0]+"\"", "Change", "", []string{"Note", "copies on servers keep the old comment; the key itself does not change"}, func() error {
		return sshkeys.SetComment(a.Host.FS, k, v[0], pass)
	})
}

func (a *App) deleteKey(k sshkeys.Key) {
	facts, phrase := []string{"Fingerprint", orDash(k.Fingerprint)}, ""
	if k.Private {
		facts, phrase = append(facts, "Warning", "the private key is lost for good, and with it every login that depends on it. Servers keep the public key until you remove it there"), "DELETE "+k.Name()
	}
	a.own("Delete "+k.Path, "Delete", phrase, facts, func() error { return sshkeys.Delete(a.Host.FS, k) })
}

func (a *App) authorize(line string) {
	added := false
	if a.own("Let this key log in to "+a.User+" on this computer", "Allow", "", []string{"Key", line, "File", sshkeys.AuthorizedFile(a.keyDir())}, func() (err error) {
		added, err = sshkeys.Authorize(a.Host.FS, a.keyDir(), line)
		return
	}) && !added {
		a.message("Nothing to do", "This key is allowed already.")
	}
}

func (a *App) authorizedKeys() {
	for {
		l, ok := load(a, "Reading", func(context.Context) ([]sshkeys.Entry, error) { return sshkeys.Authorized(a.Host.FS, a.keyDir()) })
		if !ok {
			return
		}
		items := []ui.Item{{Label: "Allow another key"}}
		for _, e := range l {
			d := e.Fingerprint
			if len(e.Options) > 0 {
				d += "  with limits"
			}
			items = append(items, ui.Item{Label: orDash(e.Comment), Detail: d})
		}
		n, ok := a.UI.Menu("Who may log in to this account", "These keys open "+a.User+" on this computer. Choose one to see or remove it.", items, "Back")
		if !ok {
			return
		}
		if n == 0 {
			if v, ok := a.UI.Form("Allow another key", "Paste the public key, or name its .pub file.", []ui.Field{{Label: "Public key or file", Check: func(s string) error { _, err := a.publicKey(s); return err }}}); ok {
				if line, err := a.publicKey(v[0]); err == nil {
					a.authorize(line)
				}
			}
			continue
		}
		e := l[n-1]
		facts := []string{"Comment", orDash(e.Comment), "Fingerprint", e.Fingerprint, "Type", e.Type, "Limits", orDash(strings.Join(e.Options, " ")),
			"Previous version", "stays next to the file as authorized_keys" + sshkeys.BackupSuffix}
		if len(l) == 1 {
			facts = append(facts, "Warning", "this is the last key. Without it, only a password opens this account through SSH, if that is allowed at all")
		}
		a.own("Remove this key from "+sshkeys.AuthorizedFile(a.keyDir()), "Remove", "", facts, func() error { return sshkeys.Revoke(a.Host.FS, a.keyDir(), e.Fingerprint) })
	}
}

var errNoKey = errors.New("there is no key pair yet; generate one under SSH Keys first")
