package app

import (
	"fmt"
	"strings"

	"github.com/germanloera/dast/internal/sshd"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/users"
)

func (a *App) rootAccount() {
	for {
		r, ok := query[users.RootStatus](a, users.RootStatusID, struct{}{})
		if !ok {
			return
		}
		// Without an SSH server there is nothing to allow or deny.
		remote := ""
		if a.Host.HasTool("sshd") {
			s, ok := query[sshd.Status](a, sshd.StatusID, struct{}{})
			if !ok {
				return
			}
			remote = s.Values[sshd.RootLogin]
		}
		state := map[string]string{users.PasswordSet: "set", users.PasswordLocked: "locked", users.PasswordNone: "none, no login with a password", users.PasswordEmpty: "EMPTY, anyone can log in"}[r.Password]
		items := []ui.Item{{Label: "Details", Detail: "who can act as root, and how"},
			{Label: "Disable Root Login", Detail: "through SSH and with a password; sudo keeps working"}}
		act := []func(){func() { a.UI.Show(rootDocument(r, state, remote)) }, func() { a.disableRoot(r, remote) }}
		add := func(label, detail string, f func()) {
			items, act = append(items, ui.Item{Label: label, Detail: detail}), append(act, f)
		}
		if r.Password == users.PasswordLocked {
			add("Unlock the password", "", func() { a.change(users.RootLockID, "Unlock", users.RootLockParams{}) })
		} else if r.Password != users.PasswordNone {
			add("Lock the password", "now "+state, func() { a.change(users.RootLockID, "Lock", users.RootLockParams{Locked: true}) })
		}
		add("Set a new password", "", func() {
			help := fmt.Sprintf("at least %d characters; nothing is shown while you type", users.MinPassword)
			if v, ok := a.secret("Password of root", "Password", help, users.CheckPassword); ok {
				a.change(users.RootPasswordID, "Set", users.RootPasswordParams{Password: users.Password(v[0])})
			}
		})
		if remote != "" {
			add("Root login through SSH", "now "+remote, func() { a.sshOption(sshd.Options[0], remote) })
		}
		n, ok := a.UI.Menu("Root Account", "Password: "+state+". Through SSH: "+orDash(remote)+".", items, "Back")
		if !ok {
			return
		}
		act[n]()
	}
}

func rootDocument(r users.RootStatus, state, remote string) ui.Document {
	b := ui.Block{Heading: "Ways to act as root"}
	b.Add("Password", "%s", state)
	console := "refused"
	if (r.Password == users.PasswordSet || r.Password == users.PasswordEmpty) && !r.Expired && !r.NoShell {
		console = "possible with the password"
	}
	b.Add("At the console, \"su\"", "%s", console)
	b.Add("Through SSH", "%s", orDash(map[string]string{"": "no SSH server installed", "no": "refused", "yes": "allowed", "prohibit-password": "allowed with a key only"}[remote]))
	account := "active; scheduled jobs and services run as root"
	if r.Expired || r.NoShell {
		account = "RESTRICTED: the account is expired or has no login shell, which can break scheduled jobs and \"sudo -i\""
	}
	b.Add("The account itself", "%s", account)
	rescue := "asks for root's password"
	if r.Rescue {
		rescue = "opens a shell without a password"
	} else if r.Password != users.PasswordSet {
		rescue = "opens no shell, because root has no usable password"
	}
	b.Add("Rescue mode", "%s", rescue)
	s := ui.Block{Heading: "Administrators with sudo", Headers: []string{"User", "Works", "Reason"}}
	for _, x := range r.Admins {
		s.Rows = append(s.Rows, []string{x.Name, map[bool]string{true: "yes", false: "NO"}[x.Works], orDash(x.Why)})
	}
	if len(r.Admins) == 0 {
		s.Notes = append(s.Notes, "there is none, so root is the only administrator")
	}
	return ui.Document{Title: "Root Account", Blocks: []ui.Block{b, s, {Notes: []string{
		"DAST does not delete root, change its number, let it expire or take its shell away. That would break scheduled jobs, package scripts and repairs"}}}}
}

// disableRoot closes both ways in, one after the other. SSH comes first: it
// can return by itself, and the password is still there meanwhile.
func (a *App) disableRoot(r users.RootStatus, remote string) {
	var works, todo []string
	for _, x := range r.Admins {
		if x.Works {
			works = append(works, x.Name)
		}
	}
	if len(works) == 0 {
		a.message("Cannot continue", "There is no other working administrator. Create one under Users & Groups and give it a password first.", "Nothing was changed.")
		return
	}
	ssh, password := remote != "" && remote != "no", r.Password == users.PasswordSet || r.Password == users.PasswordEmpty
	if ssh {
		todo = append(todo, "refuse root in the SSH server")
	}
	if password {
		todo = append(todo, "lock the password of root")
	}
	if len(todo) == 0 {
		a.message("Nothing to do", "Root can log in neither through SSH nor with a password.")
		return
	}
	a.message("Disable Root Login", "DAST will: "+strings.Join(todo, ", then ")+". Each step is shown and confirmed on its own.",
		"Working administrators: "+strings.Join(works, ", ")+". They go on using sudo.")
	if ssh {
		if _, ok := a.change(sshd.ChangeID, "Refuse", sshd.Params{Set: map[string]string{sshd.RootLogin: "no"}}); !ok && !a.DryRun {
			a.message("Stopped", "The SSH rule is not in place or not confirmed yet, so the password of root was not locked.")
			return
		}
	}
	if password {
		a.change(users.RootLockID, "Lock", users.RootLockParams{Locked: true})
	}
}
