package guard

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/services"
	"github.com/germanloera/dast/internal/users"
)

// Operation IDs.
const (
	ViewID   = "guard.view"
	SetID    = "guard.set"
	BlockID  = "guard.block"
	FreeID   = "guard.free"
	RemoveID = "guard.remove"
)

const (
	account    = "dast-guard"
	unitPath   = "/etc/systemd/system/" + Unit + ".service"
	scriptPath = "/etc/init.d/" + Unit
)

// unitText starts the service with the single right to change network rules.
const unitText = `# Managed by DAST. Remove it with "Brute Force Protection" in DAST.
[Unit]
Description=DAST protection against password guessing
After=network-pre.target nftables.service ufw.service firewalld.service systemd-journald.service
StartLimitIntervalSec=0

[Service]
Type=notify
ExecStart=` + Program + ` ` + Arg + `
Restart=always
RestartSec=5
WatchdogSec=60
User=` + account + `
Group=` + account + `
SupplementaryGroups=systemd-journal
StateDirectory=dast-guard
StateDirectoryMode=0700
RuntimeDirectory=dast-guard
RuntimeDirectoryMode=0755
UMask=0077
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
MemoryMax=256M
TasksMax=64

[Install]
WantedBy=multi-user.target
`

// scriptText is for systems without systemd.
const scriptText = `#!/bin/sh
# Managed by DAST. Remove it with "Brute Force Protection" in DAST.
### BEGIN INIT INFO
# Provides:          ` + Unit + `
# Required-Start:    $remote_fs $syslog $network
# Required-Stop:     $remote_fs $syslog $network
# Should-Start:      nftables ufw firewalld
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: DAST protection against password guessing
### END INIT INFO
PATH=/usr/sbin:/usr/bin:/sbin:/bin
. /lib/lsb/init-functions
NAME=` + Unit + `
DAEMON=` + Program + `
PIDFILE=/run/$NAME.pid

start() {
	install -d -m 755 -o ` + account + ` -g ` + account + ` /run/dast-guard
	install -d -m 700 -o ` + account + ` -g ` + account + ` ` + StateDir + `
	start-stop-daemon --start --quiet --oknodo --background --make-pidfile --pidfile $PIDFILE --exec /usr/bin/setpriv -- \
		--reuid ` + account + ` --regid ` + account + ` --groups adm --inh-caps=-all,+net_admin --ambient-caps=-all,+net_admin \
		--bounding-set=-all,+net_admin --no-new-privs $DAEMON ` + Arg + `
}
stop() {
	start-stop-daemon --stop --quiet --oknodo --retry TERM/15/KILL/5 --remove-pidfile --pidfile $PIDFILE || return
	rm -f /run/dast-guard/control.sock
	[ ! -d /run/dast-guard ] || rmdir /run/dast-guard
}
case "$1" in
start) log_daemon_msg "Starting $NAME"; start; log_end_msg $? ;;
stop) log_daemon_msg "Stopping $NAME"; stop; log_end_msg $? ;;
restart | force-reload) log_daemon_msg "Restarting $NAME"; stop; start; log_end_msg $? ;;
status) status_of_proc -p $PIDFILE "$DAEMON" "$NAME" ;;
*) echo "Usage: $0 {start|stop|restart|force-reload|status}" >&2; exit 2 ;;
esac
`

// startFile is how the service is started on this system.
func startFile(f fsx.FS) (p, text string, mode fs.FileMode) {
	if f.Exists("/run/systemd/system") {
		return unitPath, unitText, 0o644
	}
	return scriptPath, scriptText, 0o755
}

// self reads this program. Tests replace it.
var self = func() ([]byte, error) {
	p, err := permissions.TrustedSelf()
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

func service(ctx context.Context, env *operation.Env, name string) (services.Service, error) {
	l, err := services.New(env.Run, env.FS).Get(ctx, name)
	if err != nil {
		return services.Service{}, err
	}
	return l[0], nil
}

// Fail2ban reports whether the other well-known protection is running.
func Fail2ban(ctx context.Context, env *operation.Env) bool {
	s, err := service(ctx, env, "fail2ban")
	return err == nil && s.Running()
}

func hasAccount(env *operation.Env) (bool, error) {
	db, err := users.Load(env.FS)
	if err != nil {
		return false, err
	}
	return db.User(account) != nil, nil
}

func read(env *operation.Env, p string) ([]byte, error) {
	b, err := env.FS.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func tool(ctx context.Context, env *operation.Env, name string, args ...string) error {
	_, err := env.Run.Run(ctx, execx.Cmd{Name: name, Args: args, Timeout: time.Minute})
	return err
}

// do controls the service and makes systemd read its file again first.
func do(ctx context.Context, env *operation.Env, action string) error {
	if env.FS.Exists("/run/systemd/system") {
		if err := tool(ctx, env, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	return services.New(env.Run, env.FS).Do(ctx, action, Unit)
}

// installed is everything that belongs to the service.
type installed struct {
	program, start, policy []byte
	account                bool
	service                services.Service
}

func look(ctx context.Context, env *operation.Env) (s installed, err error) {
	p, _, _ := startFile(env.FS)
	var e [5]error
	s.program, e[0] = read(env, Program)
	s.start, e[1] = read(env, p)
	s.policy, e[2] = read(env, PolicyPath)
	s.account, e[3] = hasAccount(env)
	s.service, e[4] = service(ctx, env, Unit)
	return s, errors.Join(e[:]...)
}

func (s installed) any() bool { return s.program != nil || s.start != nil || s.account }

// restore returns to s after a failed change. The files in /etc come from the
// backup.
func (s installed) restore(ctx context.Context, env *operation.Env, ref string) error {
	var errs []error
	now, err := look(ctx, env)
	errs = append(errs, err)
	if now.start != nil && !s.service.Enabled() {
		errs = append(errs, do(ctx, env, services.Disable))
	}
	if now.start != nil && (!s.service.Running() || s.program == nil) {
		errs = append(errs, do(ctx, env, services.Stop))
	}
	if ref != "" {
		_, err := env.Backups.Restore(ref)
		errs = append(errs, err)
	}
	if s.program != nil {
		errs = append(errs, putProgram(env, s.program))
	} else {
		errs = append(errs, env.FS.Remove(Program), removeEmpty(env))
	}
	if s.account != now.account {
		if s.account {
			errs = append(errs, addAccount(ctx, env))
		} else {
			errs = append(errs, tool(ctx, env, "userdel", account))
		}
	}
	if s.start == nil {
		if env.FS.Exists("/run/systemd/system") {
			errs = append(errs, tool(ctx, env, "systemctl", "daemon-reload"))
		}
		return errors.Join(errs...)
	}
	if s.service.Enabled() {
		errs = append(errs, do(ctx, env, services.Enable))
	}
	if s.service.Running() {
		errs = append(errs, do(ctx, env, services.Restart))
	}
	return errors.Join(errs...)
}

func (s installed) restored(ctx context.Context, env *operation.Env) error {
	now, err := look(ctx, env)
	if err != nil {
		return err
	}
	if now.any() != s.any() || now.service.Enabled() != s.service.Enabled() {
		return errors.New("the previous state of the protection was not restored completely")
	}
	if s.service.Running() {
		return works(ctx, env)
	}
	return nil
}

func putProgram(env *operation.Env, b []byte) error {
	if err := env.FS.MkdirAll(ProgramDir, 0o755); err != nil {
		return err
	}
	return env.FS.WriteAtomic(Program, b, fsx.Meta{Mode: 0o755})
}

// removeEmpty deletes the program's directory unless something else is in it.
func removeEmpty(env *operation.Env) error {
	if l, err := env.FS.ReadDir(ProgramDir); err != nil || len(l) > 0 {
		return nil
	}
	return env.FS.Remove(ProgramDir)
}

func addAccount(ctx context.Context, env *operation.Env) error {
	return tool(ctx, env, "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--comment", "DAST protection", account)
}

var pause = 500 * time.Millisecond

// works asks the running service, and looks into the kernel as well.
func works(ctx context.Context, env *operation.Env) error {
	var last error
	for range 40 {
		s, err := Ask(env.FS)
		if err == nil && s.Active {
			if _, ok, err := (nft{env.Run}).loaded(ctx); err != nil || !ok {
				return errors.Join(errors.New("the service runs, but its firewall table is missing"), err)
			}
			return nil
		}
		if last = err; err == nil {
			last = errors.New(orUnknown(s.Problem))
		}
		time.Sleep(pause)
	}
	return fmt.Errorf("the protection does not work: %w. See the log of the service %s", last, Unit)
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown reason"
	}
	return s
}

// --- set up and configure

// SetParams installs the protection or changes its policy.
type SetParams struct {
	Policy Policy `json:"policy"`
	// Beside accepts that Fail2ban is running as well.
	Beside bool `json:"beside,omitempty"`
}

type set struct {
	p      SetParams
	before installed
	// program and text are the wanted contents.
	program    []byte
	path, text string
	mode       fs.FileMode
	restart    bool
}

func (*set) ID() string             { return SetID }
func (*set) Level() operation.Level { return operation.Reversible }

func (c *set) Validate(ctx context.Context, env *operation.Env) error {
	var err error
	if c.p.Policy, err = c.p.Policy.Validate(); err != nil {
		return err
	}
	if _, err := env.Run.Look("nft"); err != nil {
		return errors.New("the program nft is needed (package nftables)")
	}
	if _, err := env.Run.Look("sshd"); err != nil {
		return errors.New("the SSH server is not installed, so there is nothing to protect")
	}
	if _, err := pick(env.FS, env.Run); err != nil {
		return err
	}
	if !c.p.Beside && Fail2ban(ctx, env) {
		return errors.New("Fail2ban is already running. Two protections at once block addresses twice and make it harder to unblock them")
	}
	return nil
}

func (c *set) Plan(ctx context.Context, env *operation.Env) (p operation.Plan, err error) {
	p.Summary = "Change the protection against password guessing"
	if c.before, err = look(ctx, env); err != nil {
		return p, err
	}
	b := c.before
	if c.program, err = self(); err != nil {
		return p, err
	}
	c.path, c.text, c.mode = startFile(env.FS)
	file := func(path string) { p.Files = append(p.Files, operation.FileChange{Path: path, Action: "write"}) }
	if !b.any() {
		p.Summary = "Switch on the protection against password guessing"
	}
	if !b.account {
		p.Changes = append(p.Changes, operation.Change{Subject: account, Action: "create", Detail: "system account without login, only for this service"})
	}
	if string(b.program) != string(c.program) {
		c.restart = true
		p.Changes = append(p.Changes, operation.Change{Subject: Program, Action: "write", Detail: "a copy of this program, owned by root"})
	}
	if string(b.start) != c.text {
		c.restart = true
		file(c.path)
	}
	if string(b.policy) != string(c.p.Policy.encode()) {
		file(PolicyPath)
		p.Changes = append(p.Changes, c.differences()...)
	}
	m := services.New(env.Run, env.FS)
	if !b.service.Enabled() {
		p.Commands = append(p.Commands, m.Command(services.Enable, Unit))
	}
	if c.restart = c.restart || !b.service.Running(); c.restart {
		p.Commands = append(p.Commands, m.Command(services.Restart, Unit))
		p.Changes = append(p.Changes, operation.Change{Subject: "nftables table " + Table, Action: "load", Detail: "separate from all other firewall rules, which stay as they are"})
	}
	if p.Nothing = len(p.Files)+len(p.Changes)+len(p.Commands) == 0; p.Nothing {
		return p, nil
	}
	if Fail2ban(ctx, env) {
		p.Warnings = append(p.Warnings, "Fail2ban is running too. An address can then be blocked by both and must be unblocked in both")
	}
	if c.p.Policy.MaxFailures < 3 {
		p.Warnings = append(p.Warnings, "with so few attempts, a single typing mistake can block somebody")
	}
	p.Undo = "the previous files, account and service state return"
	p.State = operation.Fingerprint(string(b.program), string(b.start), string(b.policy), string(c.program), fmt.Sprint(b.account, b.service.Running(), b.service.Enabled()))
	return p, nil
}

// differences lists the settings that change.
func (c *set) differences() (out []operation.Change) {
	old, err := parsePolicy(c.before.policy)
	fresh := c.before.policy == nil || err != nil
	a, b := old.Facts(), c.p.Policy.Facts()
	for i := 0; i < len(b); i += 2 {
		if fresh {
			out = append(out, operation.Change{Subject: b[i], Action: "set to " + b[i+1]})
		} else if a[i+1] != b[i+1] {
			out = append(out, operation.Change{Subject: b[i], Action: "set to " + b[i+1], Detail: "now " + a[i+1]})
		}
	}
	return
}

// Facts lists the settings as pairs of name and value.
func (p Policy) Facts() []string {
	allow := strings.Join(p.Allow, ", ")
	if allow == "" {
		allow = "none"
	}
	longer := "no"
	if p.Progressive {
		longer = "doubles each time, up to " + Minutes(p.MaxBan)
	}
	return []string{"Failed attempts", fmt.Sprint(p.MaxFailures), "Within", Minutes(p.Window), "Blocked for", Minutes(p.Ban),
		"Longer for repeated attacks", longer, "Starts anew after", Minutes(p.Forget) + " without a block", "Never blocked", allow, "Protected services", strings.Join(p.Services, ", ")}
}

// Minutes writes a time in the largest fitting unit.
func Minutes(n int) string {
	unit := "minute"
	if n >= 48*60 && n%(24*60) == 0 {
		n, unit = n/(24*60), "day"
	} else if n >= 60 && n%60 == 0 {
		n, unit = n/60, "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

func (c *set) Apply(ctx context.Context, env *operation.Env) error {
	if !c.before.account {
		if err := addAccount(ctx, env); err != nil {
			return err
		}
	}
	if string(c.before.program) != string(c.program) {
		if err := putProgram(env, c.program); err != nil {
			return err
		}
	}
	if err := env.FS.MkdirAll("/etc/dast", 0o755); err != nil {
		return err
	}
	// The service reads it without being root; it holds nothing secret.
	if err := env.FS.WriteAtomic(PolicyPath, c.p.Policy.encode(), fsx.Meta{Mode: 0o644}); err != nil {
		return err
	}
	if string(c.before.start) != c.text {
		if err := env.FS.WriteAtomic(c.path, []byte(c.text), fsx.Meta{Mode: c.mode}); err != nil {
			return err
		}
	}
	if !c.before.service.Enabled() {
		if err := do(ctx, env, services.Enable); err != nil {
			return err
		}
	}
	if c.restart {
		return do(ctx, env, services.Restart)
	}
	_, err := ask(env.FS, command{Do: doReload, By: env.User})
	return err
}

func (c *set) Verify(ctx context.Context, env *operation.Env) error {
	if err := works(ctx, env); err != nil {
		return err
	}
	s, err := service(ctx, env, Unit)
	if err != nil {
		return err
	}
	if !s.Enabled() {
		return errors.New("the service does not start with the system")
	}
	p, err := LoadPolicy(env.FS)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(p, c.p.Policy) {
		return errors.New("the saved policy is not the wanted one")
	}
	return nil
}

func (c *set) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	return c.before.restore(ctx, env, ref)
}

// VerifyUndo implements operation.UndoVerifier.
func (c *set) VerifyUndo(ctx context.Context, env *operation.Env) error {
	return c.before.restored(ctx, env)
}

// --- remove

type remove struct {
	before installed
	state  map[string][]byte
}

func (*remove) ID() string             { return RemoveID }
func (*remove) Level() operation.Level { return operation.Reversible }
func (*remove) Validate(ctx context.Context, env *operation.Env) error {
	s, err := look(ctx, env)
	if err == nil && !s.any() && s.policy == nil {
		err = errors.New("the protection is not installed")
	}
	return err
}

func (c *remove) Plan(ctx context.Context, env *operation.Env) (p operation.Plan, err error) {
	if c.before, err = look(ctx, env); err != nil {
		return p, err
	}
	p.Summary = "Remove the protection against password guessing completely"
	start, _, _ := startFile(env.FS)
	for _, f := range []string{start, PolicyPath} {
		if env.FS.Exists(f) {
			p.Files = append(p.Files, operation.FileChange{Path: f, Action: "delete"})
		}
	}
	if c.before.start != nil {
		m := services.New(env.Run, env.FS)
		p.Commands = []string{m.Command(services.Disable, Unit), m.Command(services.Stop, Unit)}
	}
	for _, x := range [][2]string{{Program, "the copy of DAST that the service used"}, {StateDir, "blocked addresses and history"}} {
		if env.FS.Exists(x[0]) {
			p.Changes = append(p.Changes, operation.Change{Subject: x[0], Action: "delete", Detail: x[1]})
		}
	}
	if c.before.account {
		p.Changes = append(p.Changes, operation.Change{Subject: account, Action: "delete", Detail: "system account of the service"})
	}
	p.Changes = append(p.Changes, operation.Change{Subject: "nftables table " + Table, Action: "delete", Detail: "all blocks end; other firewall rules stay"})
	p.Warnings = []string{"passwords can then be guessed without a limit, unless something else protects this computer", "the history is deleted for good; export it first if you need it"}
	p.Undo = "if the removal fails, everything returns"
	p.State = operation.Fingerprint(string(c.before.program), string(c.before.start), string(c.before.policy), fmt.Sprint(c.before.account, c.before.service.Running()))
	return p, nil
}

// Files in StateDir.
var stateFiles = []string{statePath, historyPath, historyPath + ".1", StateDir + "/lock"}

func (c *remove) Apply(ctx context.Context, env *operation.Env) error {
	if c.before.start != nil {
		for _, a := range []string{services.Disable, services.Stop} {
			if err := do(ctx, env, a); err != nil {
				return err
			}
		}
	}
	if _, err := env.Run.Look("nft"); err == nil {
		if err := (nft{env.Run}).remove(ctx); err != nil {
			return err
		}
	}
	start, _, _ := startFile(env.FS)
	if start == scriptPath && c.before.start != nil {
		defer func() { _ = tool(ctx, env, "update-rc.d", Unit, "remove") }() // works only without the script
	}
	c.state = map[string][]byte{}
	for _, p := range stateFiles {
		b, err := read(env, p)
		if err != nil {
			return err
		}
		if b != nil {
			c.state[p] = b
		}
	}
	for _, p := range append([]string{start, PolicyPath, Program}, stateFiles...) {
		if err := removeFile(env, p); err != nil {
			return err
		}
	}
	if err := removeEmpty(env); err != nil {
		return err
	}
	if err := env.FS.Remove(StateDir); err != nil {
		return err
	}
	if start == unitPath {
		if err := tool(ctx, env, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	if c.before.account {
		return tool(ctx, env, "userdel", account)
	}
	return nil
}

// removeFile also deletes in StateDir, which belongs to the service. Nothing
// there can lead elsewhere: the names are fixed and deleting follows no links.
func removeFile(env *operation.Env, p string) error {
	if !strings.HasPrefix(p, StateDir+"/") {
		return env.FS.Remove(p)
	}
	if st, err := env.FS.Lstat(StateDir); err != nil || !st.IsDir() {
		return nil
	}
	if err := os.Remove(env.FS.Host(p)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (c *remove) Verify(ctx context.Context, env *operation.Env) error {
	s, err := look(ctx, env)
	if err != nil {
		return err
	}
	if s.any() || s.policy != nil || env.FS.Exists(StateDir) {
		return errors.New("something of the protection is left")
	}
	if _, err := env.Run.Look("nft"); err == nil {
		if have, ok, err := (nft{env.Run}).loaded(ctx); err != nil || ok || have != nil {
			return errors.Join(errors.New("the firewall table is still there"), err)
		}
	}
	return nil
}

func (c *remove) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	var errs []error
	if len(c.state) > 0 {
		// Owned by root first; the start of the service hands it over.
		errs = append(errs, env.FS.Mkdir(StateDir, fsx.Meta{Mode: 0o700}))
		for p, b := range c.state {
			if !env.FS.Exists(p) && env.FS.CheckTrusted(StateDir) == nil {
				errs = append(errs, env.FS.WriteAtomic(p, b, fsx.Meta{Mode: 0o600}))
			}
		}
	}
	return errors.Join(append(errs, c.before.restore(ctx, env, ref))...)
}

// VerifyUndo implements operation.UndoVerifier.
func (c *remove) VerifyUndo(ctx context.Context, env *operation.Env) error {
	return c.before.restored(ctx, env)
}

// --- block and unblock by hand

// BlockParams names an address. Minutes of 0 blocks it without end.
type BlockParams struct {
	Addr    string `json:"addr"`
	Minutes int    `json:"minutes,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

type block struct {
	p      BlockParams
	free   bool
	addr   netip.Addr
	before *Ban
}

func (c *block) ID() string {
	if c.free {
		return FreeID
	}
	return BlockID
}
func (*block) Level() operation.Level { return operation.Reversible }

func (c *block) Validate(ctx context.Context, env *operation.Env) error {
	n, err := ParseNetwork(c.p.Addr)
	if err != nil || !n.IsSingleIP() && n != subject(n.Addr()) {
		return fmt.Errorf("invalid address %q", c.p.Addr)
	}
	if c.p.Minutes < 0 || c.p.Minutes > mostMinutes {
		return errors.New("invalid time")
	}
	if len(c.p.Reason) > 200 {
		return errors.New("the reason is too long")
	}
	c.addr = n.Addr()
	s, err := Ask(env.FS)
	if err != nil {
		return err
	}
	if !s.Active {
		return errors.New("the protection does not work at the moment: " + orUnknown(s.Problem))
	}
	if c.free {
		return nil
	}
	p, err := LoadPolicy(env.FS)
	if err != nil {
		return err
	}
	admins := func(n netip.Prefix) string {
		for a, u := range Admins(ctx, env.FS, env.Run) {
			if n.Contains(a) {
				return "the administrator " + u + " is logged in from there"
			}
		}
		return ""
	}
	if why := newEngine(p, admins).allowed(subject(c.addr)); why != "" {
		return fmt.Errorf("%s cannot be blocked: %s", c.p.Addr, why)
	}
	return nil
}

func (c *block) find(env *operation.Env) (*Ban, error) {
	r, err := ask(env.FS, command{Do: doList})
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(r.Bans, func(b Ban) bool { return b.Net == subject(c.addr) }); i >= 0 {
		return &r.Bans[i], nil
	}
	return nil, nil
}

func (c *block) Plan(_ context.Context, env *operation.Env) (p operation.Plan, err error) {
	// Planning a dry run needs no rights, but the list does.
	if c.before, err = c.find(env); err != nil && !env.DryRun {
		return p, err
	}
	err = nil
	name := short(subject(c.addr))
	if c.free {
		p.Summary = "Unblock " + name
		p.Nothing = c.before == nil && !env.DryRun
		p.Changes = []operation.Change{{Subject: name, Action: "unblock", Detail: "its failed logins are forgotten, too"}}
	} else {
		how := "until it is unblocked by hand"
		if c.p.Minutes > 0 {
			how = "for " + Minutes(c.p.Minutes)
		} else {
			p.Warnings = append(p.Warnings, "addresses often pass to other people after a while; a limited time is usually better")
		}
		p.Summary = "Block " + name
		p.Changes = []operation.Change{{Subject: name, Action: "block", Detail: how + ", for the SSH ports only"}}
		if c.addr.Is6() {
			p.Warnings = append(p.Warnings, "with IPv6 the whole network "+name+" is blocked, because one customer can use all its addresses")
		}
		if w := Local(c.addr); w != "" {
			p.Warnings = append(p.Warnings, "this address belongs to your own surroundings ("+w+")")
		}
	}
	p.Undo = "the list of blocked addresses returns to its present state"
	p.State = operation.Fingerprint(fmt.Sprint(c.before != nil))
	return p, nil
}

func (c *block) Apply(_ context.Context, env *operation.Env) error {
	q := command{Do: doFree, Addr: c.addr, By: env.User}
	if !c.free {
		q.Do, q.Seconds, q.Reason = doBlock, int64(c.p.Minutes)*60, c.p.Reason
		if q.Reason == "" {
			q.Reason = "by hand"
		}
	}
	_, err := ask(env.FS, q)
	return err
}

func (c *block) Verify(ctx context.Context, env *operation.Env) error {
	b, err := c.find(env)
	if err != nil {
		return err
	}
	have, _, err := (nft{env.Run}).loaded(ctx)
	if err != nil {
		return err
	}
	if (b != nil) == c.free || have[subject(c.addr)] == c.free {
		return errors.New("the firewall does not have the wanted state")
	}
	return nil
}

func (c *block) Rollback(_ context.Context, env *operation.Env, _ string) error {
	now, err := c.find(env)
	if err != nil {
		return err
	}
	if c.before == nil {
		if now == nil {
			return nil
		}
		_, err = ask(env.FS, command{Do: doFree, Addr: c.addr, By: env.User})
		return err
	}
	q := command{Do: doBlock, Addr: c.addr, Reason: c.before.Reason, By: env.User}
	if !c.before.Until.IsZero() {
		q.Seconds = max(1, int64(c.before.Left(env.Now())/time.Second))
	}
	_, err = ask(env.FS, q)
	return err
}

// VerifyUndo implements operation.UndoVerifier.
func (c *block) VerifyUndo(_ context.Context, env *operation.Env) error {
	now, err := c.find(env)
	if err == nil && (now != nil) != (c.before != nil) {
		err = errors.New("the list of blocked addresses was not restored")
	}
	return err
}

// --- view

// ViewParams limits how much of the history is read.
type ViewParams struct {
	Events int `json:"events"`
}

// View is everything the screens show.
type View struct {
	Installed bool              `json:"installed"`
	Outdated  bool              `json:"outdated"` // the service is another build of DAST
	Status    *Status           `json:"status,omitempty"`
	Problem   string            `json:"problem,omitempty"` // why nothing answers
	Policy    Policy            `json:"policy"`
	Bans      []Ban             `json:"bans"`
	Events    []Event           `json:"events"`
	Fail2ban  bool              `json:"fail2ban"`
	NoNft     bool              `json:"no_nft"`
	NoSSH     bool              `json:"no_ssh"`
	Admins    map[string]string `json:"admins"` // addresses of logged-in administrators
	Networks  []string          `json:"networks"`
}

type view struct {
	p ViewParams
	v View
}

func (*view) ID() string                                                       { return ViewID }
func (*view) Level() operation.Level                                           { return operation.ReadOnly }
func (*view) Validate(context.Context, *operation.Env) error                   { return nil }
func (*view) Plan(context.Context, *operation.Env) (p operation.Plan, _ error) { return }
func (*view) Verify(context.Context, *operation.Env) error                     { return nil }
func (*view) Rollback(context.Context, *operation.Env, string) error           { return nil }
func (c *view) Result() any                                                    { return c.v }

func (c *view) Apply(ctx context.Context, env *operation.Env) error {
	s, err := look(ctx, env)
	if err != nil {
		return err
	}
	v := View{Installed: s.any(), Policy: Default(), Fail2ban: Fail2ban(ctx, env), Admins: map[string]string{}}
	_, err = env.Run.Look("nft")
	v.NoNft = err != nil
	_, err = env.Run.Look("sshd")
	v.NoSSH = err != nil
	if b, err := self(); err == nil && s.program != nil {
		_, text, _ := startFile(env.FS)
		v.Outdated = string(b) != string(s.program) || text != string(s.start)
	}
	if s.policy != nil {
		if p, err := parsePolicy(s.policy); err != nil {
			v.Problem = err.Error()
		} else {
			v.Policy = p
		}
	}
	if st, err := Ask(env.FS); err != nil {
		if v.Problem == "" {
			v.Problem = err.Error()
		}
	} else {
		v.Status = &st
		if r, err := ask(env.FS, command{Do: doList}); err == nil {
			v.Bans = r.Bans
		} else {
			v.Problem = err.Error()
		}
	}
	if v.Events, err = ReadHistory(env.FS, min(max(c.p.Events, 0), 20000)); errors.Is(err, fs.ErrPermission) && env.DryRun {
		v.Problem = "a dry run without root rights cannot show the blocked addresses and the history"
	} else if err != nil {
		return err
	}
	for a, u := range Admins(ctx, env.FS, env.Run) {
		v.Admins[a.String()] = u
	}
	v.Networks = networks()
	c.v = v
	return nil
}

// Registry returns the operations of this package.
func Registry() operation.Registry {
	return operation.Registry{
		ViewID:   operation.Build(func(p ViewParams) operation.Operation { return &view{p: p} }),
		SetID:    operation.Build(func(p SetParams) operation.Operation { return &set{p: p} }),
		RemoveID: operation.Build(func(struct{}) operation.Operation { return &remove{} }),
		BlockID:  operation.Build(func(p BlockParams) operation.Operation { return &block{p: p} }),
		FreeID:   operation.Build(func(p BlockParams) operation.Operation { return &block{p: p, free: true} }),
	}
}
