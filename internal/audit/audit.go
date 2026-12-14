// Package audit looks at the security of the whole computer. It only reads,
// and says so whenever something could not be checked.
package audit

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/cockpit"
	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/firewall"
	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/sshd"
	"github.com/germanloera/dast/internal/users"
)

// Class tells how bad something is.
type Class int

// Classes, the worst first.
const (
	Critical Class = iota
	High
	Warning
	Information
)

var classes = [...]string{"critical", "high", "warning", "information"}

func (c Class) String() string { return classes[c] }

// MarshalText implements encoding.TextMarshaler.
func (c Class) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (c *Class) UnmarshalText(b []byte) error {
	n := slices.Index(classes[:], string(b))
	if n < 0 {
		return fmt.Errorf("unknown class %q", b)
	}
	*c = Class(n)
	return nil
}

// Finding is one result.
type Finding struct {
	Class Class  `json:"class"`
	Area  string `json:"area"`
	What  string `json:"what"`
	Why   string `json:"why,omitempty"`
	How   string `json:"how,omitempty"`
	// Screen is the label of the module where it can be changed.
	Screen string `json:"screen,omitempty"`
}

// The areas in the order of the report.
const (
	RootLogin   = "Root login"
	Admins      = "Administrative users"
	Policies    = "SSH policies"
	Passwords   = "Password authentication"
	Keys        = "Key-based authentication"
	Failures    = "Failed login attempts"
	Blocked     = "Blocked addresses"
	Ports       = "Open ports"
	Firewall    = "Firewall"
	Updates     = "Security updates"
	Unattended  = "Automatic updates"
	Containers  = "Containers"
	Exposed     = "Exposed services"
	Permissions = "Permissions of files"
	Backups     = "Backups"
	Remote      = "Remote administration"
)

// Areas lists all of them.
var Areas = []string{RootLogin, Admins, Policies, Passwords, Keys, Failures, Blocked, Ports, Firewall, Updates, Unattended, Containers, Exposed, Permissions, Backups, Remote}

// States of an area.
const (
	Fine      = "nothing found"
	Found     = "findings"
	Unchecked = "not checked"
	Partly    = "partly checked"
)

// Area is the result for one of them.
type Area struct {
	Name  string   `json:"name"`
	State string   `json:"state"`
	Notes []string `json:"notes,omitempty"` // why something was not checked
}

// Report is the whole result.
type Report struct {
	Time     time.Time `json:"time"`
	Host     string    `json:"host"`
	Root     bool      `json:"as_root"` // without it much cannot be read
	Findings []Finding `json:"findings"`
	Areas    []Area    `json:"areas"`
}

// Count returns the number of findings of a class.
func (r Report) Count(c Class) (n int) {
	for _, f := range r.Findings {
		if f.Class == c {
			n++
		}
	}
	return
}

// Known is a fact, or the reason why it is not known.
type Known[T any] struct {
	V   T
	Err error
}

// Listener is a program that waits for connections.
type Listener struct {
	Proto   string
	Addr    netip.Addr // unspecified for all addresses
	Port    int
	Program string
}

func (l Listener) local() bool { return l.Addr.IsLoopback() }

func (l Listener) String() string {
	s := fmt.Sprintf("%d/%s", l.Port, l.Proto)
	if l.Program != "" {
		s += " (" + l.Program + ")"
	}
	return s
}

// Open is a file that others may read or change.
type Open struct {
	Path  string
	What  string
	Grave Class
}

// Update is the state of the packages.
type Update struct {
	Security []string
	Lists    time.Time // when they were last fetched
	Restart  bool
}

// Saved is a backup.
type Saved struct {
	Time time.Time
	What string
}

// Facts are what Judge works with.
type Facts struct {
	Root     bool
	Users    Known[*users.DB]
	NoSSH    bool // no SSH server installed
	SSH      Known[sshd.Status]
	Guard    Known[guard.View]
	Failed   Known[map[string]int] // in the last day, by address
	Wall     Known[firewall.View]
	Listen   Known[[]Listener]
	Update   Known[Update]
	Auto     string // state of the automatic updates
	Docker   Known[docker.View]
	Cockpit  Known[cockpit.View]
	Open     Known[[]Open]
	Backups  Known[[]Saved]
	NoShadow bool
}

// risky are services that do not belong on an open network.
var risky = map[int]string{
	21: "FTP sends passwords without encryption", 23: "Telnet sends passwords without encryption",
	69: "TFTP has no passwords", 111: "rpcbind helps attackers and is misused for attacks on others",
	512: "rexec has no encryption", 513: "rlogin has no encryption", 514: "rsh has no encryption",
	139: "file sharing of Windows is attacked all the time", 445: "file sharing of Windows is attacked all the time",
	161: "SNMP often has a known password", 389: "LDAP sends passwords without encryption",
	631:  "printing is meant for the local network",
	873:  "rsync has no encryption",
	2049: "NFS trusts the other computers", 2375: "Docker without a check of who gives orders", 3389: "remote desktops are attacked all the time",
	1433: "a database", 3306: "a database", 5432: "a database", 6379: "a database that often has no password", 9200: "a database that often has no password",
	11211: "a cache without passwords, misused for attacks on others", 27017: "a database that often has no password",
	5900: "remote desktops often have weak passwords", 5901: "remote desktops often have weak passwords", 6000: "the X server shows and controls the whole screen",
	10000: "Webmin controls the whole computer", 16509: "libvirt without encryption controls all virtual machines",
}

// Judge makes a report from facts. The same facts always give the same report.
func Judge(f Facts, host string, now time.Time) Report {
	r := Report{Time: now, Host: host, Root: f.Root}
	missing := map[string][]string{}
	done := map[string]bool{}
	add := func(c Class, area, screen, what, why, how string) {
		r.Findings = append(r.Findings, Finding{c, area, what, why, how, screen})
	}
	// skip notes what is not known; ok areas are those that were looked at.
	skip := func(err error, areas ...string) bool {
		for _, a := range areas {
			if err == nil {
				done[a] = true
			} else if t := err.Error(); !slices.Contains(missing[a], t) {
				missing[a] = append(missing[a], t)
			}
		}
		return err != nil
	}

	ssh, db := f.SSH.V, f.Users.V
	on := !f.NoSSH && (ssh.Running || ssh.OnDemand)
	public := func(port int, proto string) (string, bool) {
		if f.Wall.Err != nil {
			return "perhaps everybody, as the firewall cannot be read", true
		}
		s := f.Wall.V.Public(port, proto)
		return s, strings.HasPrefix(s, "everybody")
	}

	// --- accounts
	if !skip(f.Users.Err, RootLogin, Admins) {
		for _, u := range db.Users {
			if u.UID == 0 && u.Name != "root" {
				add(Critical, RootLogin, "Users & Groups", "the account "+u.Name+" has the user number 0 and is therefore root", "A second root account is the usual back door of intruders", "If you did not create it on purpose, remove it and look for the way it came in")
			}
			if u.Password == users.PasswordEmpty && !users.NoLogin(u.Shell) && !u.Expired(now) {
				add(Critical, Admins, "Users & Groups", "the account "+u.Name+" has an empty password", "Everybody can log in with this name", "Give the account a password or lock it")
			}
		}
		var admins []string
		for _, u := range db.Users {
			if db.CanAdminister(u, now) {
				admins = append(admins, u.Name)
			}
		}
		if len(admins) > 0 {
			add(Information, Admins, "Users & Groups", "administrators: "+strings.Join(admins, ", "), "Whoever gets into one of these accounts controls the computer", "Keep only those that are needed")
		}
		for _, g := range slices.Sorted(keysOf(users.RootGroups)) {
			if x := db.Group(g); x != nil && len(x.Members) > 0 {
				l := slices.Sorted(slices.Values(x.Members))
				add(Warning, Admins, "Users & Groups", "members of the group "+g+": "+strings.Join(l, ", "), "The group is as powerful as root: "+users.RootGroups[g]+". No password is asked for", "Take out everybody who does not need it")
			}
		}
		if f.NoShadow {
			skip(errors.New("only root can read the states of the passwords and the rules of sudo"), RootLogin, Admins)
		} else {
			if u := db.User("root"); u != nil && u.Password == users.PasswordSet {
				add(Information, RootLogin, "Root Account", "root has a password", "Whoever knows it can log in at the console, and nobody sees later which person it was", "Administrators can use sudo instead. Then the password of root can be locked")
			}
			if l := db.Passwordless(); len(l) > 0 {
				add(Warning, Admins, "Users & Groups", "full rights through sudo without a password: "+strings.Join(l, ", "), "Every program that runs with such an account can become root unnoticed", "Remove NOPASSWD from the rules in /etc/sudoers.d after the account has a password")
			}
		}
	}

	// --- SSH
	sshAreas := []string{RootLogin, Policies, Passwords, Keys}
	switch {
	case f.NoSSH:
		for _, a := range sshAreas {
			done[a] = true
		}
		add(Information, Policies, "", "no SSH server is installed", "", "")
	case skip(f.SSH.Err, sshAreas...):
	case f.NoShadow:
		skip(errRoot, sshAreas...)
	case !on:
		add(Information, Policies, "SSH Server", "the SSH server does not run", "Its settings matter again when it is started", "")
	default:
		sshSettings(f, public, add)
	}

	// --- attacks
	protected := false
	if !f.NoSSH && !skip(f.Guard.Err, Blocked) {
		g := f.Guard.V
		protected = g.Status != nil && g.Status.Active || g.Fail2ban
		pass := slices.ContainsFunc(ssh.Access, func(a sshd.Access) bool { return a.Password })
		switch {
		case g.Installed && !protected:
			add(High, Blocked, "Brute Force Protection", "the protection against password guessing is installed, but does not work", "Attackers can try passwords without end", "See why under Brute Force Protection: "+cmp.Or(g.Problem, "no reason is known"))
		case !protected && f.SSH.Err != nil:
			done[Blocked] = false
			skip(errors.New("there is no protection, and it is not known whether passwords are accepted"), Blocked)
		case !protected && on && pass:
			add(Warning, Blocked, "Brute Force Protection", "nothing stops the guessing of passwords", "Attackers can try passwords without end", "Switch on the Brute Force Protection, or allow only keys")
		case protected && len(g.Bans) > 0:
			add(Information, Blocked, "Brute Force Protection", fmt.Sprintf("%d addresses are blocked now", len(g.Bans)), "", "")
		}
	} else if f.NoSSH {
		done[Blocked] = true
	}
	if !skip(f.Failed.Err, Failures) && len(f.Failed.V) > 0 {
		type from struct {
			addr string
			n    int
		}
		sum, l := 0, []from{}
		for a, n := range f.Failed.V {
			sum, l = sum+n, append(l, from{a, n})
		}
		slices.SortFunc(l, func(a, b from) int { return cmp.Or(b.n-a.n, strings.Compare(a.addr, b.addr)) })
		var most []string
		for _, x := range l[:min(3, len(l))] {
			most = append(most, fmt.Sprintf("%s (%d)", x.addr, x.n))
		}
		c := Information
		if sum >= 100 && !protected {
			c = Warning
		}
		add(c, Failures, "Brute Force Protection", fmt.Sprintf("%d failed logins from %d addresses within a day, most from %s", sum, len(l), strings.Join(most, ", ")), "Attackers try names and passwords on every computer they find", "Keys instead of passwords, and the Brute Force Protection, make this harmless")
	}

	// --- network
	if !skip(f.Wall.Err, Firewall) {
		w := f.Wall.V
		switch {
		case !w.Active:
			add(Warning, Firewall, "Firewall", "no firewall is switched on", "Every program that listens can be reached, also one that is installed later", "Switch it on under Firewall. DAST keeps SSH open")
		case w.Incoming == firewall.Allow:
			add(Warning, Firewall, "Firewall", "the firewall lets everything in that no rule forbids", "Every program that listens can be reached", "Let it refuse what no rule allows")
		}
	}
	var published []int // Docker passes them on, whatever the firewall says
	if f.Docker.Err == nil {
		for _, c := range f.Docker.V.Containers {
			for _, p := range c.Ports {
				if p.Host > 0 {
					published = append(published, p.Host)
				}
			}
		}
	}
	if !skip(f.Listen.Err, Ports, Exposed) {
		var all []string
		seen := map[string]bool{}
		bad := map[string]Class{}
		for _, l := range f.Listen.V {
			if l.local() || slices.Contains(published, l.Port) {
				continue // Docker's part says something about them
			}
			if k := l.String(); !seen[k] {
				seen[k] = true
				all = append(all, k)
			}
			why, is := risky[l.Port]
			if !is || cockpitPort(f, l.Port) {
				continue
			}
			who, wide := public(l.Port, l.Proto)
			if who == "nobody" {
				continue
			}
			c := Warning
			if wide {
				c = High
			}
			what := l.String() + " can be reached by " + who
			if old, ok := bad[what]; !ok || c < old {
				if !ok {
					area, how := Exposed, "If only this computer needs it, let the program listen on 127.0.0.1 only. Otherwise limit it under Firewall to the addresses that need it"
					if l.Port == 2375 || l.Port == 5900 || l.Port == 5901 || l.Port == 3389 || l.Port == 10000 || l.Port == 16509 {
						area = Remote
					}
					add(c, area, "Firewall", what, capital(why), how)
				}
				bad[what] = c
			}
		}
		if len(all) > 0 {
			add(Information, Ports, "Firewall", "programs wait for connections from other computers: "+strings.Join(all, ", "), "Each of them can have faults", "Remove or stop what is not needed")
		}
	}

	// --- updates
	if !skip(f.Update.Err, Updates) {
		u := f.Update.V
		if n := len(u.Security); n > 0 {
			l := strings.Join(u.Security[:min(8, n)], ", ")
			if n > 8 {
				l += ", ..."
			}
			add(High, Updates, "Software & Packages", fmt.Sprintf("%d security updates are waiting: %s", n, l), "The faults that they repair are known to everybody", "Install them under Software & Packages")
		}
		if u.Lists.IsZero() {
			add(Warning, Updates, "Software & Packages", "the lists of packages were never fetched", "So nobody knows which updates are waiting", "Refresh the lists under Software & Packages")
		} else if d := int(now.Sub(u.Lists).Hours() / 24); d >= 7 {
			add(Warning, Updates, "Software & Packages", "the lists of packages are older than a week", "So nobody knows which updates are waiting", "Refresh the lists under Software & Packages")
		}
		if u.Restart {
			add(Warning, Updates, "", "the computer must be restarted to use its updates", "Until then the old programs run on, with their faults", "Restart it when it suits")
		}
	}
	done[Unattended] = true
	if f.Auto != "enabled" {
		add(Warning, Unattended, "Software & Packages", "security updates are not installed by themselves ("+f.Auto+")", "They are late when nobody thinks of them", "Install the package unattended-upgrades and enable it with: dpkg-reconfigure unattended-upgrades")
	}

	// --- containers
	if !skip(f.Docker.Err, Containers) {
		v := f.Docker.V
		if v.Trouble != "" {
			skip(fmt.Errorf("Docker does not answer: %s", v.Trouble), Containers)
		}
		if v.Has("engine") && !v.Service.Running() {
			skip(errors.New("Docker does not run, so its containers cannot be seen"), Containers)
		}
		for _, l := range v.TCP {
			if !l.TLS {
				add(Critical, Remote, "Docker Management", "Docker takes orders over the network at "+l.Address+" without checking who sends them", "Whoever reaches this address is root on this computer", "Remove the address from the settings of Docker and use SSH (docker -H ssh://...)")
			}
		}
		for _, x := range docker.Audit(v, now) {
			if strings.HasPrefix(x.What, "members of the group docker") || strings.HasPrefix(x.What, "it takes orders") {
				continue // said above
			}
			c := map[docker.Severity]Class{docker.Grave: High, docker.Notable: Warning, docker.Minor: Information}[x.Severity]
			add(c, Containers, "Docker Management", x.Object+": "+x.What, x.Why, x.How)
		}
	}

	// --- files
	skip(f.Open.Err, Permissions)
	if len(f.Open.V) > 0 || f.Open.Err == nil {
		done[Permissions] = true
		for _, o := range f.Open.V {
			add(o.Grave, Permissions, "", o.Path+" "+o.What, "Users or programs without rights could read secrets, or become root", "See who uses it, then take the rights away with chmod and chown")
		}
	}
	if !skip(f.Backups.Err, Backups) {
		var last *Saved
		for i, b := range f.Backups.V {
			if last == nil || b.Time.After(last.Time) {
				last = &f.Backups.V[i]
			}
		}
		switch {
		case last == nil:
			add(Warning, Backups, "Backup & Restore", "there is no backup of the settings of this computer", "After a mistake or a broken disk everything has to be set up again", "Make one under Backup & Restore and copy it to another computer")
		case now.Sub(last.Time) > 31*24*time.Hour:
			add(Warning, Backups, "Backup & Restore", "the last backup is from "+last.Time.Local().Format("2006-01-02"), "It lacks everything that was changed since", "Make a new one under Backup & Restore and copy it to another computer")
		default:
			add(Information, Backups, "Backup & Restore", "the last backup is from "+last.Time.Local().Format("2006-01-02")+" ("+last.What+")", "A backup on the same disk does not help when the disk breaks", "Copy it to another computer")
		}
	}
	if !skip(f.Cockpit.Err, Remote) {
		v := f.Cockpit.V
		switch {
		case v.Installed && v.Active && v.Open:
			c := Warning
			if strings.Contains(v.Reach, "everybody") || strings.Contains(v.Reach, "not known") {
				c = High
			}
			add(c, Remote, "Cockpit", "Cockpit can be reached by: "+v.Reach, "Its page controls the whole computer, and a password is all it takes", "Limit it to networks that you trust, under Cockpit")
		case v.Installed && v.Active && len(v.Settings.Networks) > 0:
			add(Information, Remote, "Cockpit", "Cockpit can be reached by: "+v.Reach, "", "")
		}
	}

	slices.SortStableFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(int(a.Class-b.Class), slices.Index(Areas, a.Area)-slices.Index(Areas, b.Area), strings.Compare(a.What, b.What))
	})
	r.Findings = slices.Compact(r.Findings)
	for _, a := range Areas {
		x := Area{Name: a, State: Fine, Notes: missing[a]}
		switch {
		case len(x.Notes) > 0 && done[a]:
			x.State = Partly
		case !done[a]:
			x.State = Unchecked
		case slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Area == a }):
			x.State = Found
		}
		r.Areas = append(r.Areas, x)
	}
	return r
}

func sshSettings(f Facts, public func(int, string) (string, bool), add func(c Class, area, screen, what, why, how string)) {
	ssh := f.SSH.V
	const screen = "SSH Server"
	wide := false
	for _, p := range ssh.Ports {
		_, w := public(p, "tcp")
		wide = wide || w
	}
	protected := f.Guard.Err == nil && (f.Guard.V.Fail2ban || f.Guard.V.Status != nil && f.Guard.V.Status.Active)
	var pass, key, weak []string
	for _, a := range ssh.Access {
		if a.User == "root" {
			switch {
			case a.Password:
				add(High, RootLogin, screen, "root can log in through SSH with a password", "Attackers know this name and only have to guess the password", "Set the root login to no, or to keys only")
			case a.Key:
				add(Warning, RootLogin, screen, "root can log in through SSH with a key", "Nobody sees later which person it was", "Log in with a name of your own and use sudo")
			}
			continue
		}
		if a.Password {
			pass = append(pass, a.User)
			if !a.Key {
				weak = append(weak, a.User)
			}
		}
		if a.Key {
			key = append(key, a.User)
		}
	}
	if len(pass) > 0 {
		c := Information
		if wide && !protected {
			c = Warning
		}
		add(c, Passwords, screen, "these accounts can log in through SSH with a password: "+strings.Join(pass, ", "), "Passwords can be guessed, keys cannot", "Set up keys for them, then switch the password login off")
	}
	if len(key) > 0 {
		add(Information, Keys, "SSH Keys", "these accounts can log in with a key: "+strings.Join(key, ", "), "", "")
	}
	if len(weak) > 0 {
		add(Information, Keys, "SSH Keys", "these accounts have no key: "+strings.Join(weak, ", "), "A key is safer than a password", "Make one and copy it here, under SSH Keys")
	}
	if len(pass)+len(key) == 0 {
		add(Warning, Keys, screen, "nobody but root can log in through SSH", "The computer cannot be reached when something goes wrong", "Set up a key for an administrator")
	}
	if n, err := strconv.Atoi(ssh.Values[sshd.MaxTries]); err == nil && n > 6 {
		add(Warning, Policies, screen, fmt.Sprintf("%d attempts are allowed in every connection", n), "This makes guessing faster. The usual value is 6", "Set a smaller value")
	}
	if ssh.Values[sshd.LoginGrace] == "0" {
		add(Warning, Policies, screen, "a connection may wait for its login without end", "Many of them keep others out", "Set a time to log in, for example 60 seconds")
	}
	if ssh.Values[sshd.KeyAuth] == "no" {
		add(Warning, Policies, screen, "the login with keys is switched off", "Only passwords are left, and those can be guessed", "Switch it on")
	}
	if ssh.Conflict != "" {
		add(Information, Policies, screen, "DAST cannot change the settings of the SSH server: "+ssh.Conflict, "", "")
	}
}

func cockpitPort(f Facts, port int) bool {
	return f.Cockpit.Err == nil && f.Cockpit.V.Installed && f.Cockpit.V.Settings.Port == port
}

func keysOf[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
