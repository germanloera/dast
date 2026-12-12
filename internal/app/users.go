package app

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/users"
	"github.com/germanloera/dast/internal/validation"
)

// accounts reads the local account files.
func (a *App) accounts() (*users.DB, bool) {
	db, err := users.Load(a.Host.FS)
	if err != nil {
		a.message("Not available", err.Error())
	}
	return db, err == nil
}

func (a *App) users() {
	for {
		n, ok := a.UI.Menu("Users & Groups", "Local accounts. Accounts from directory services are managed there.", []ui.Item{
			{Label: "Users", Detail: "change, lock, delete"},
			{Label: "Create a user"},
			{Label: "Groups", Detail: "members, rename, delete"},
			{Label: "Create a group"},
			{Label: "Passwords and expiry", Detail: "state of all users; needs administrator rights"},
			{Label: "Sudo rules", Detail: "single commands as root; needs administrator rights"},
		}, "Back")
		if !ok {
			return
		}
		switch n {
		case 0:
			a.userList()
		case 1:
			a.createUser()
		case 2:
			a.groupList()
		case 3:
			a.createGroup()
		case 4:
			a.passwordStates()
		case 5:
			a.sudoRules()
		}
	}
}

func (a *App) userList() {
	for {
		db, ok := a.accounts()
		if !ok {
			return
		}
		var items []ui.Item
		var names []string
		for _, u := range db.Users {
			if u.System {
				continue
			}
			d := strings.Trim(u.Info, ",")
			if db.IsAdmin(u.Name) {
				d = "[administrator] " + d
			}
			items, names = append(items, ui.Item{Label: u.Name, Detail: d}), append(names, u.Name)
		}
		n, ok := a.UI.Menu("Users", "System accounts are not listed.", items, "Back")
		if !ok {
			return
		}
		a.oneUser(names[n])
	}
}

func (a *App) oneUser(name string) {
	for {
		db, ok := a.accounts()
		if !ok {
			return
		}
		u := db.User(name)
		if u == nil {
			return // renamed or deleted
		}
		admin, group := db.IsAdmin(name), db.AdminGroup()
		adminItem := ui.Item{Label: "Make administrator", Detail: "full rights through sudo"}
		if admin {
			adminItem = ui.Item{Label: "Take away administrator rights"}
		}
		n, ok := a.UI.Menu(name, fmt.Sprintf("Number %d, home %s, shell %s. Groups: %s.", u.UID, u.Home, u.Shell, orDash(strings.Join(db.GroupsOf(name), ", "))), []ui.Item{
			{Label: "Change", Detail: "name, description, home directory, shell"},
			{Label: "Groups"}, adminItem,
			{Label: "Set password"}, {Label: "Expiry", Detail: "of the account and the password"},
			{Label: "Lock", Detail: "refuse all logins"}, {Label: "Unlock"}, {Label: "Delete"},
		}, "Back")
		if !ok {
			return
		}
		p := users.ModifyParams{Name: name, NewName: name, Info: u.Info, Home: u.Home, Shell: u.Shell, Groups: db.GroupsOf(name)}
		switch n {
		case 0:
			v, ok := a.UI.Form("Change "+name, "", []ui.Field{
				{Label: "User name", Value: name, Check: validation.Username},
				{Label: "Description", Value: u.Info},
				{Label: "Home directory", Value: u.Home, Help: "a new value moves the directory", Check: validation.AbsPath},
				{Label: "Login shell", Value: u.Shell, Options: shells(db, u.Shell)},
			})
			if ok {
				p.NewName, p.Info, p.Home, p.Shell = v[0], v[1], v[2], v[3]
				if _, done := a.change(users.ModifyID, "Save", p); done {
					name = p.NewName
				}
			}
		case 1:
			if g, ok := a.pickGroups(db, p.Groups); ok {
				p.Groups = g
				a.change(users.ModifyID, "Save", p)
			}
		case 2:
			if group == "" {
				a.message("Not available", "There is no group for administrators. Is sudo installed?")
				continue
			}
			if admin {
				p.Groups = slices.DeleteFunc(p.Groups, func(g string) bool { return slices.Contains(users.AdminGroups, g) })
			} else {
				p.Groups = append(p.Groups, group)
			}
			a.change(users.ModifyID, "Save", p)
		case 3:
			if pw, must, ok := a.newPassword("Set password of "+name, false); ok {
				a.change(users.PasswordID, "Set password", users.PasswordParams{Name: name, Password: users.Password(pw), MustChange: must})
			}
		case 4:
			v, ok := a.UI.Form("Expiry of "+name, "", []ui.Field{
				{Label: "Account valid until", Help: "year-month-day; the account stops working on this day. Empty means it never expires", Check: checkDate},
				{Label: "Password valid for", Value: "0", Help: "days; 0 means without limit", Check: validation.IntRange(0, 9999)},
			})
			if ok {
				days, _ := strconv.Atoi(v[1])
				a.change(users.ExpiryID, "Save", users.ExpiryParams{Name: name, Expires: v[0], MaxDays: days})
			}
		case 5, 6:
			a.change(users.LockID, map[int]string{5: "Lock", 6: "Unlock"}[n], users.LockParams{Name: name, Locked: n == 5})
		case 7:
			v, ok := a.UI.Form("Delete "+name, "", []ui.Field{{Label: "Home directory", Value: "keep", Options: []string{"keep", "delete"},
				Help: u.Home + " with all files of this user"}})
			if ok {
				a.change(users.DeleteID, "Delete", users.DeleteParams{Name: name, Home: v[0] == "delete"})
			}
		}
	}
}

func checkDate(s string) error {
	if s == "" {
		return nil
	}
	if _, err := time.Parse(time.DateOnly, s); err != nil {
		return errors.New("write the date as year-month-day, for example 2027-01-31")
	}
	return nil
}

func shells(db *users.DB, current string) []string {
	out := slices.Clone(db.Shells)
	for _, s := range []string{"/usr/sbin/nologin", current} {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// newPassword asks twice, without showing what is typed.
func (a *App) newPassword(title string, optional bool) (pw string, must, ok bool) {
	check := users.CheckPassword
	help := fmt.Sprintf("at least %d characters; nothing is shown while you type", users.MinPassword)
	if optional {
		help += ". Leave empty to create the user without a password"
		check = func(s string) error {
			if s == "" {
				return nil
			}
			return users.CheckPassword(s)
		}
	}
	v, ok := a.secret(title, "Password", help, check, ui.Field{Label: "Must be changed at the next login", Value: "no", Options: []string{"no", "yes"}})
	if !ok {
		return "", false, false
	}
	return v[0], v[1] == "yes", true
}

// secret asks for something twice, without showing it, and for more fields.
func (a *App) secret(title, label, help string, check func(string) error, more ...ui.Field) ([]string, bool) {
	for {
		v, ok := a.UI.Form(title, "", append([]ui.Field{{Label: label, Secret: true, Help: help, Check: check}, {Label: "Repeat " + strings.ToLower(label), Secret: true}}, more...))
		if !ok {
			return nil, false
		}
		if v[0] == v[1] {
			return append(v[:1:1], v[2:]...), true
		}
		a.message("Not accepted", "The two entries are different. Please type them again.")
	}
}

func (a *App) pickGroups(db *users.DB, have []string) ([]string, bool) {
	var items []ui.Item
	var on []bool
	for _, g := range db.Groups {
		d := ""
		if slices.Contains(users.AdminGroups, g.Name) {
			d = "administrators"
		} else if why := users.RootGroups[g.Name]; why != "" {
			d = "equals administrator rights"
		}
		items, on = append(items, ui.Item{Label: g.Name, Detail: d}), append(on, slices.Contains(have, g.Name))
	}
	on, ok := a.UI.Checklist("Groups", "Choose the groups in addition to the user's own one.", items, on)
	if !ok {
		return nil, false
	}
	out := []string{}
	for i, g := range db.Groups {
		if on[i] {
			out = append(out, g.Name)
		}
	}
	return out, true
}

func (a *App) createUser() {
	db, ok := a.accounts()
	if !ok {
		return
	}
	shell := "/bin/bash"
	if !slices.Contains(db.Shells, shell) {
		shell = "/bin/sh"
	}
	v, ok := a.UI.Form("Create a user", "", []ui.Field{
		{Label: "User name", Help: "small letters, digits, - and _", Check: validation.Username},
		{Label: "Description", Help: "for example the full name"},
		{Label: "Home directory", Help: "empty for /home and the user name"},
		{Label: "Login shell", Value: shell, Options: shells(db, shell)},
		{Label: "Administrator", Value: "no", Options: []string{"no", "yes"}, Help: "full rights through sudo"},
	})
	if !ok {
		return
	}
	p := users.CreateParams{Name: v[0], Info: v[1], Home: v[2], Shell: v[3]}
	if p.Home == "" {
		p.Home = "/home/" + p.Name
	}
	if v[4] == "yes" {
		if db.AdminGroup() == "" {
			a.message("Not available", "There is no group for administrators. Is sudo installed?")
			return
		}
		p.Groups = []string{db.AdminGroup()}
	}
	pw, must, ok := a.newPassword("Password of "+p.Name, true)
	if !ok {
		return
	}
	p.Password, p.MustChange = users.Password(pw), must && pw != ""
	a.change(users.CreateID, "Create", p)
}

func (a *App) passwordStates() {
	l, ok := query[[]users.Listed](a, users.ListID, struct{}{})
	if !ok {
		return
	}
	b := ui.Block{Headers: []string{"User", "Password", "Account expires", "Logins"}}
	for _, u := range l {
		logins := "allowed"
		if u.Locked {
			logins = "refused"
		}
		b.Rows = append(b.Rows, []string{u.Name, u.Password, orDash(u.Expires), logins})
	}
	a.UI.Show(ui.Document{Title: "Passwords and expiry", Blocks: []ui.Block{b}})
}

func (a *App) groupList() {
	for {
		db, ok := a.accounts()
		if !ok {
			return
		}
		items := make([]ui.Item, len(db.Groups))
		// Groups made for people first.
		groups := slices.Clone(db.Groups)
		slices.SortStableFunc(groups, func(x, y users.Group) int {
			switch {
			case x.System == y.System:
				return strings.Compare(x.Name, y.Name)
			case x.System:
				return 1
			}
			return -1
		})
		for i, g := range groups {
			items[i] = ui.Item{Label: g.Name, Detail: strings.Join(g.Members, ", ")}
			if g.System {
				items[i].Detail = strings.TrimSpace("[system] " + items[i].Detail)
			}
		}
		n, ok := a.UI.Menu("Groups", "", items, "Back")
		if !ok {
			return
		}
		a.oneGroup(db, groups[n])
	}
}

func (a *App) oneGroup(db *users.DB, g users.Group) {
	items := []ui.Item{{Label: "Members"}}
	if !g.System {
		items = append(items, ui.Item{Label: "Rename"}, ui.Item{Label: "Delete"})
	}
	n, ok := a.UI.Menu("Group "+g.Name, fmt.Sprintf("Number %d. Members: %s.", g.GID, orDash(strings.Join(g.Members, ", "))), items, "Back")
	if !ok {
		return
	}
	switch n {
	case 0:
		var names []string
		var list []ui.Item
		var on []bool
		for _, u := range db.Users {
			if in := slices.Contains(g.Members, u.Name); in || !u.System {
				names, list, on = append(names, u.Name), append(list, ui.Item{Label: u.Name, Detail: strings.Trim(u.Info, ",")}), append(on, in)
			}
		}
		on, ok := a.UI.Checklist("Members of "+g.Name, "", list, on)
		if !ok {
			return
		}
		p := users.GroupParams{Name: g.Name}
		for i, u := range names {
			if on[i] {
				p.Members = append(p.Members, u)
			}
		}
		a.change(users.GroupMembers, "Save", p)
	case 1:
		if v, ok := a.UI.Form("Rename "+g.Name, "", []ui.Field{{Label: "New name", Value: g.Name, Check: validation.Username}}); ok {
			a.change(users.GroupRenameID, "Rename", users.GroupParams{Name: g.Name, NewName: v[0]})
		}
	case 2:
		a.change(users.GroupDeleteID, "Delete", users.GroupParams{Name: g.Name})
	}
}

func (a *App) createGroup() {
	v, ok := a.UI.Form("Create a group", "", []ui.Field{
		{Label: "Name", Check: validation.Username},
		{Label: "For a service", Value: "no", Options: []string{"no", "yes"}, Help: "uses a number from the system range"},
	})
	if ok {
		a.change(users.GroupCreateID, "Create", users.GroupParams{Name: v[0], System: v[1] == "yes"})
	}
}

func (a *App) sudoRules() {
	for {
		l, ok := query[[]users.Rule](a, users.RulesID, struct{}{})
		if !ok {
			return
		}
		items := []ui.Item{{Label: "Add or replace a rule", Detail: "allow single commands"}}
		for _, r := range l {
			items = append(items, ui.Item{Label: r.Text, Detail: r.File})
		}
		n, ok := a.UI.Menu("Sudo rules", "Choose a rule made by DAST to remove it. Others can only be viewed.", items, "Back")
		switch {
		case !ok:
			return
		case n == 0:
			v, ok := a.UI.Form("Sudo rule", "To give full rights, make the user an administrator instead.", []ui.Field{
				{Label: "User or group", Help: "write % before the name of a group", Check: required},
				{Label: "Commands", Help: "full paths, separated by semicolons, for example /usr/bin/systemctl restart nginx", Check: required},
				{Label: "Ask for the password", Value: "yes", Options: []string{"yes", "no"}},
			})
			if !ok {
				continue
			}
			p := users.RuleParams{Who: v[0], NoPassword: v[2] == "no"}
			for _, c := range strings.Split(v[1], ";") {
				if c = strings.TrimSpace(c); c != "" {
					p.Commands = append(p.Commands, c)
				}
			}
			a.change(users.RuleID, "Save", p)
		case l[n-1].Who != "":
			a.change(users.RuleID, "Remove", users.RuleParams{Who: l[n-1].Who, Remove: true})
		default:
			a.message("Sudo rule", l[n-1].Text, "This rule is in "+l[n-1].File+" and was not made by DAST.")
		}
	}
}
