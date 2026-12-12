package users

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/operation"
)

// Operation IDs for the root account. Its number, shell and expiry date are
// never changed: scheduled jobs, "sudo -i" and package scripts depend on them.
const (
	RootStatusID   = "root.status"
	RootLockID     = "root.lock"
	RootPasswordID = "root.password"
)

// RootLockParams locks or unlocks the password of root.
type RootLockParams struct {
	Locked bool `json:"locked"`
}

// RootPasswordParams sets the password of root.
type RootPasswordParams struct {
	Password Password `json:"password"`
}

// RootStatus tells who can act as root, and how.
type RootStatus struct {
	Password string `json:"password"`
	Expired  bool   `json:"expired,omitempty"`
	NoShell  bool   `json:"no_shell,omitempty"`
	// Rescue is set if rescue mode opens a shell without root's password.
	Rescue bool        `json:"rescue,omitempty"`
	Admins []RootAdmin `json:"admins,omitempty"`
}

// RootAdmin is an account that can become root with sudo.
type RootAdmin struct {
	Name  string `json:"name"`
	Works bool   `json:"works"`
	Why   string `json:"why,omitempty"`
}

var fullRE = regexp.MustCompile(`(?m)^\s*\((ALL|root)( ?: ?ALL)?\) (NOPASSWD: ?|PASSWD: ?)?ALL$`)

// fullRights reads the answer of sudo. The last rule that fits wins, so a
// later exclusion can take the rights away again.
func fullRights(out string) bool {
	m := fullRE.FindAllStringIndex(out, -1)
	return len(m) > 0 && !strings.Contains(out[m[len(m)-1][1]:], "!")
}

// admins asks sudo itself which administrators have full rights.
func (d *DB) admins(ctx context.Context, env *operation.Env) (out []RootAdmin) {
	for _, u := range d.Users {
		if u.UID == 0 || !d.IsAdmin(u.Name) {
			continue
		}
		a := RootAdmin{Name: u.Name}
		switch r, err := env.Run.Run(ctx, execx.Cmd{Name: "sudo", Args: []string{"-n", "-l", "-U", u.Name}}); {
		case !d.CanAdminister(u, env.Now()):
			a.Why = "the account is locked or expired, or has no password or login shell"
		case err != nil:
			a.Why = "sudo does not confirm the rights: " + err.Error()
		case !fullRights(r.Stdout):
			a.Why = "sudo does not give full rights"
		default:
			a.Works = true
		}
		out = append(out, a)
	}
	return
}

// rescueOpen looks for the setting that lets rescue mode start without a
// password.
func rescueOpen(env *operation.Env) bool {
	for _, p := range append(env.FS.Glob("/etc/systemd/system/rescue.service.d/*.conf"), env.FS.Glob("/etc/systemd/system/emergency.service.d/*.conf")...) {
		if s := env.FS.ReadString(p); strings.Contains(s, "SYSTEMD_SULOGIN_FORCE=1") || strings.Contains(s, "sulogin --force") {
			return true
		}
	}
	return false
}

func lockRoot(x RootLockParams) spec {
	arg := "-U"
	if x.Locked {
		arg = "-L"
	}
	return spec{
		destroys: x.Locked,
		prepare: func(env *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
			u := db.User("root")
			if u == nil || u.UID != 0 {
				return nil, errors.New("there is no root account")
			}
			after := db.clone()
			n := after.User("root")
			if !x.Locked {
				p.Summary = "Unlock the password of root"
				p.Changes = []operation.Change{{Subject: "password of root", Action: "unlock", Detail: "the old password works again"}}
				switch u.Password {
				case PasswordLocked:
					n.Password = PasswordSet
				case PasswordSet:
					p.Nothing = true
				default:
					if db.Shadow {
						return nil, errors.New("root has no password that could be unlocked; set one instead")
					}
				}
				return after, nil
			}
			p.Summary, p.Phrase = "Lock the password of root", "LOCK root"
			p.Changes = []operation.Change{{Subject: "password of root", Action: "lock", Detail: "no login and no \"su\" with it"}}
			switch u.Password {
			case PasswordSet:
				n.Password = PasswordLocked
			case PasswordEmpty:
				n.Password = PasswordNone
			default:
				if p.Nothing = db.Shadow; p.Nothing {
					return after, nil
				}
			}
			var names, why []string
			for _, a := range db.admins(context.Background(), env) {
				if a.Works {
					names = append(names, a.Name)
				} else {
					why = append(why, a.Name+": "+a.Why)
				}
			}
			if len(names) == 0 && db.Shadow {
				msg := "there is no other working administrator. Give a user administrator rights and a password first"
				if len(why) > 0 {
					msg += " (" + strings.Join(why, "; ") + ")"
				}
				return nil, errors.New(msg)
			}
			p.State = strings.Join(names, " ")
			if len(names) > 0 {
				p.Warnings = append(p.Warnings, "administration is then possible only with sudo, through: "+strings.Join(names, ", "))
			}
			if !rescueOpen(env) {
				p.Warnings = append(p.Warnings, "rescue mode asks for root's password and then opens no shell. If the system does not start, you need another boot medium")
			}
			if env.User == "root" {
				p.Warnings = append(p.Warnings, "you are working as root now; make sure that you know the password of one of these accounts")
			}
			return after, nil
		},
		apply: func(ctx context.Context, env *operation.Env) error { return tool(ctx, env, "usermod", arg, "root") },
		verify: func(env *operation.Env, db *DB) error {
			// sudo must still work after the change.
			if x.Locked && !slices.ContainsFunc(db.admins(context.Background(), env), func(a RootAdmin) bool { return a.Works }) {
				return errors.New("sudo no longer confirms a working administrator")
			}
			return nil
		},
	}
}

func rootPassword(x RootPasswordParams) spec {
	return spec{
		prepare: func(_ *operation.Env, db *DB, p *operation.Plan) (*DB, error) {
			u := db.User("root")
			if u == nil || u.UID != 0 {
				return nil, errors.New("there is no root account")
			}
			if err := x.Password.check(); err != nil {
				return nil, err
			}
			p.Summary = "Set a new password for root"
			p.Changes = []operation.Change{{Subject: "password of root", Action: "set"}}
			if db.Shadow && u.Password != PasswordSet {
				p.Warnings = append(p.Warnings, "until now nobody could log in as root with a password; afterwards it works at the console and with \"su\"")
			}
			after := db.clone()
			n := after.User("root")
			n.Password, n.Changed = PasswordSet, anyDay
			return after, nil
		},
		apply: func(ctx context.Context, env *operation.Env) error {
			return setPassword(ctx, env, "root", x.Password, false)
		},
	}
}

type rootStatus struct{ s RootStatus }

func (*rootStatus) ID() string                                                       { return RootStatusID }
func (*rootStatus) Level() operation.Level                                           { return operation.ReadOnly }
func (*rootStatus) Validate(context.Context, *operation.Env) error                   { return nil }
func (*rootStatus) Plan(context.Context, *operation.Env) (p operation.Plan, _ error) { return }
func (*rootStatus) Verify(context.Context, *operation.Env) error                     { return nil }
func (*rootStatus) Rollback(context.Context, *operation.Env, string) error           { return nil }
func (r *rootStatus) Result() any                                                    { return r.s }
func (r *rootStatus) Apply(ctx context.Context, env *operation.Env) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	db, err := Load(env.FS)
	if err != nil {
		return err
	}
	if !db.Shadow {
		return errors.New("the password database can be read only with administrator rights")
	}
	u := db.User("root")
	if u == nil {
		return fmt.Errorf("there is no root account")
	}
	r.s = RootStatus{Password: u.Password, Expired: u.Expired(env.Now()), NoShell: NoLogin(u.Shell), Rescue: rescueOpen(env), Admins: db.admins(ctx, env)}
	return nil
}
