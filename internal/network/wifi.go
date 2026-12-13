package network

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// Operations for Wi-Fi. All go through NetworkManager.
const (
	WifiScanID    = "network.wifi.scan"
	WifiConnectID = "network.wifi.connect"
	WifiSetID     = "network.wifi.set"
)

// How a Wi-Fi network is protected.
const (
	Open     = "open"
	OWE      = "owe" // encrypted without a password
	WPA      = "wpa-psk"
	SAE      = "sae"     // WPA3 only
	Company  = "802.1x"  // needs a company login
	Outdated = "wep"     // can be broken within minutes
	noAnswer = "no-info" // security that DAST does not know
)

// AccessPoint is a Wi-Fi network in reach; of several senders with the same
// name, the strongest.
type AccessPoint struct {
	SSID     string `json:"ssid"`
	Signal   int    `json:"signal"` // percent
	Security string `json:"security"`
	Words    string `json:"words,omitempty"` // as NetworkManager says it
	Band     string `json:"band,omitempty"`
	InUse    bool   `json:"in_use,omitempty"`
}

// Known is a stored Wi-Fi connection.
type Known struct {
	SSID string `json:"ssid"`
	Name string `json:"name"`
	UUID string `json:"uuid"`
}

// WifiView is what can be seen around here.
type WifiView struct {
	Radio    string        `json:"radio"` // on, off or blocked
	Networks []AccessPoint `json:"networks,omitempty"`
	Known    []Known       `json:"known,omitempty"`
}

func (s System) radio(ctx context.Context) (string, error) {
	r, err := s.nmcli(ctx, "WIFI-HW,WIFI", "radio")
	switch {
	case err != nil:
		return "", err
	case len(r) != 1:
		return "", errors.New("NetworkManager does not say whether the radio is on")
	case r[0][0] == "disabled":
		return "blocked", nil
	case r[0][1] == "enabled":
		return "on", nil
	}
	return "off", nil
}

// security reads words such as "WPA1 WPA2" or "WPA2 802.1X".
func security(s string) string {
	switch {
	case s == "" || s == "--":
		return Open
	case strings.Contains(s, "802.1X"):
		return Company
	case strings.Contains(s, "WPA1"), strings.Contains(s, "WPA2"):
		return WPA
	case strings.Contains(s, "WPA3"):
		return SAE
	case strings.Contains(s, "OWE"):
		return OWE
	case strings.Contains(s, "WEP"):
		return Outdated
	}
	return noAnswer
}

func band(freq string) string {
	n, _ := strconv.Atoi(strings.TrimSuffix(freq, " MHz"))
	switch {
	case n >= 5925:
		return "6 GHz"
	case n >= 4900:
		return "5 GHz"
	case n > 0:
		return "2.4 GHz"
	}
	return ""
}

func parseScan(rows [][]string) (out []AccessPoint) {
	for _, r := range rows {
		if r[1] == "" {
			continue // hidden networks have no name
		}
		n, _ := strconv.Atoi(r[2]) // no strength counts as none
		a := AccessPoint{r[1], n, security(r[3]), r[3], band(r[4]), r[0] == "*"}
		i := slices.IndexFunc(out, func(x AccessPoint) bool { return x.SSID == a.SSID && x.Security == a.Security })
		switch {
		case i < 0:
			out = append(out, a)
		case a.Signal > out[i].Signal:
			a.InUse = a.InUse || out[i].InUse
			out[i] = a
		default:
			out[i].InUse = out[i].InUse || a.InUse
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Signal > out[j].Signal })
	return
}

// known lists the stored Wi-Fi connections with the names of their networks.
func (s System) known(ctx context.Context, o *Overview) (out []Known) {
	for _, p := range o.Profiles {
		if p.Type != "wireless" {
			continue
		}
		k := Known{p.Name, p.Name, p.UUID}
		if r, err := s.out(ctx, "nmcli", "--get-values", "802-11-wireless.ssid", "--escape", "no", "connection", "show", "uuid", p.UUID); err == nil && strings.TrimRight(r, "\n") != "" {
			k.SSID = strings.TrimRight(r, "\n")
		}
		out = append(out, k)
	}
	return
}

// WifiScanParams names the adapter.
type WifiScanParams struct {
	Device string `json:"device"`
}

type wifiScan struct {
	p   WifiScanParams
	out WifiView
}

func (*wifiScan) ID() string                                             { return WifiScanID }
func (*wifiScan) Level() operation.Level                                 { return operation.ReadOnly }
func (s *wifiScan) Validate(context.Context, *operation.Env) error       { return ValidName(s.p.Device) }
func (*wifiScan) Verify(context.Context, *operation.Env) error           { return nil }
func (*wifiScan) Rollback(context.Context, *operation.Env, string) error { return nil }
func (s *wifiScan) Result() any                                          { return s.out }
func (s *wifiScan) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Look for Wi-Fi networks with " + s.p.Device}, nil
}

func (s *wifiScan) Apply(ctx context.Context, env *operation.Env) error {
	y := system(env)
	o, _, err := y.adapter(ctx, s.p.Device)
	if err != nil {
		return err
	}
	if s.out.Radio, err = y.radio(ctx); err != nil {
		return err
	}
	s.out.Known = y.known(ctx, o)
	if s.out.Radio != "on" {
		return nil
	}
	list := func(rescan string) ([][]string, error) {
		return y.nmcli(ctx, "IN-USE,SSID,SIGNAL,SECURITY,FREQ", "device", "wifi", "list", "ifname", s.p.Device, "--rescan", rescan)
	}
	scan := func() ([][]string, error) {
		rows, err := list("yes")
		if err != nil { // it refuses to look again too soon
			rows, err = list("no")
		}
		return rows, err
	}
	rows, err := scan()
	// Right after the radio was switched on, the list is still empty.
	for range 6 {
		if s.out.Networks = parseScan(rows); err != nil || len(s.out.Networks) > 0 {
			break
		}
		time.Sleep(pause)
		rows, err = scan()
	}
	return err
}

// adapter finds a Wi-Fi adapter that NetworkManager controls.
func (s System) adapter(ctx context.Context, name string) (*Overview, *Link, error) {
	o, err := s.Look(ctx)
	if err != nil {
		return nil, nil, err
	}
	l := o.Link(name)
	switch {
	case l == nil || l.Kind != "wifi":
		return nil, nil, fmt.Errorf("there is no Wi-Fi adapter %q", name)
	case !o.NM:
		return nil, nil, errors.New("Wi-Fi needs NetworkManager, which is not running")
	}
	r, err := s.nmcli(ctx, "DEVICE,STATE", "device")
	if err != nil {
		return nil, nil, err
	}
	for _, d := range r {
		if d[0] == name && d[1] == "unmanaged" {
			return nil, nil, fmt.Errorf("NetworkManager does not control %s, another program does", name)
		}
	}
	return o, l, nil
}

// WifiParams ask for a connection, either a stored one or a new one.
type WifiParams struct {
	Device string `json:"device"`
	UUID   string `json:"uuid,omitempty"`
	// For a new one:
	SSID     string `json:"ssid,omitempty"`
	Security string `json:"security,omitempty"`
	Hidden   bool   `json:"hidden,omitempty"`
	Password string `json:"password,omitempty"`
	// Previous is the connection to return to. DAST fills it in.
	Previous string `json:"previous,omitempty"`
}

type wifiConnect struct {
	p    WifiParams
	file string // of a new connection
	body []byte
}

func (*wifiConnect) ID() string             { return WifiConnectID }
func (*wifiConnect) Level() operation.Level { return operation.Reversible }

// ForTrial leaves the password out, because everybody may read that record.
func (c *wifiConnect) ForTrial() any { p := c.p; p.Password = ""; return p }

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)
var hexRE = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// ValidWifiPassword checks a password for WPA.
func ValidWifiPassword(security, s string) error {
	for _, r := range s {
		if r < ' ' || r > '~' {
			return errors.New("the password may only have letters without accents, digits and the usual signs")
		}
	}
	if security == SAE && s != "" || security == WPA && (len(s) >= 8 && len(s) <= 63 || hexRE.MatchString(s)) {
		return nil
	}
	return errors.New("the password must have 8 to 63 characters")
}

func (c *wifiConnect) Validate(context.Context, *operation.Env) error {
	p := c.p
	if err := ValidName(p.Device); err != nil {
		return err
	}
	if p.UUID != "" {
		if !uuidRE.MatchString(p.UUID) || p.SSID != "" || p.Password != "" || p.Security != "" {
			return errors.New("a stored connection needs nothing but its number")
		}
		return nil
	}
	if p.SSID == "" || len(p.SSID) > 32 || strings.ContainsFunc(p.SSID, func(r rune) bool { return r < ' ' }) {
		return errors.New("the name of a Wi-Fi network has 1 to 32 characters")
	}
	switch p.Security {
	case Open, OWE:
		if p.Password != "" {
			return errors.New("this network has no password")
		}
		return nil
	case WPA, SAE:
		return ValidWifiPassword(p.Security, p.Password)
	case Company:
		return errors.New("DAST does not set up networks with a company login (802.1X). Once they are stored, it can connect to them")
	case Outdated:
		return errors.New("this network uses WEP, which anybody can break within minutes. DAST does not set it up")
	}
	return fmt.Errorf("unknown protection %q", p.Security)
}

func wifiFile(ssid string) string {
	h := sha256.Sum256([]byte(ssid))
	return fmt.Sprintf("%sdast-wifi-%x.nmconnection", profileDir, h[:6])
}

func (c *wifiConnect) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p, y := operation.Plan{}, system(env)
	o, l, err := y.adapter(ctx, c.p.Device)
	if err != nil {
		return p, err
	}
	if r, err := y.radio(ctx); err != nil || r != "on" {
		return p, errors.Join(err, errors.New("the radio is "+r))
	}
	c.p.Previous = l.UUID
	known := y.known(ctx, o)
	name := c.p.SSID
	if c.p.UUID != "" {
		i := slices.IndexFunc(known, func(k Known) bool { return k.UUID == c.p.UUID })
		if i < 0 {
			return p, errors.New("this connection is no longer stored")
		}
		name = known[i].SSID
		if p.Nothing = l.UUID == c.p.UUID; p.Nothing {
			p.Summary = fmt.Sprintf("%s is already connected to %q", l.Name, name)
			return p, nil
		}
		p.Commands = []string{"nmcli connection up uuid " + c.p.UUID + " ifname " + l.Name}
	} else {
		c.file = wifiFile(name)
		if slices.ContainsFunc(known, func(k Known) bool { return k.SSID == name }) || env.FS.Exists(c.file) {
			return p, fmt.Errorf("%q is stored already. Connect to the stored one, or remove it first if its password changed", name)
		}
		if err := c.profile(ctx, y); err != nil {
			return p, err
		}
		p.Files = []operation.FileChange{{Path: c.file, Action: "create", Secret: c.p.Password != ""}}
		p.Commands = []string{"nmcli connection load " + c.file, "nmcli connection up (for " + l.Name + ")"}
		if c.p.Password != "" {
			p.Warnings = append(p.Warnings, "NetworkManager stores the password in this file, which only root can read. DAST keeps no copy")
		}
		if c.p.Security == Open {
			p.Warnings = append(p.Warnings, "this network is not encrypted: others nearby can read what is sent without a protection of its own")
		}
	}
	p.Summary = fmt.Sprintf("Connect %s to the Wi-Fi network %q", l.Name, name)
	p.Changes = []operation.Change{{Subject: l.Name, Action: "connect", Detail: name}}
	p.Undo = "the new connection is removed, and the previous one returns if there was one"
	p.State = operation.Fingerprint(c.p.Previous, c.file)
	lockout(env, o, l.Name, &p)
	return p, nil
}

// lockout makes a change return by itself if SSH runs over the link.
func lockout(env *operation.Env, o *Overview, name string, p *operation.Plan) {
	if s := o.Sessions(name); len(s) > 0 {
		p.Warnings = append(p.Warnings, "this can cut open SSH connections ("+strings.Join(s, ", ")+"). Then log in again and start DAST to confirm")
		operation.ReturnByItself(env, p)
	}
}

// profile prepares the file. The password is added here, because the
// arguments of a program can be seen by all users.
func (c *wifiConnect) profile(ctx context.Context, y System) error {
	args := []string{"add", "type", "wifi", "ifname", c.p.Device, "con-name", c.p.SSID, "connection.uuid", ownUUID("wifi " + c.p.SSID), "ssid", c.p.SSID}
	if c.p.Hidden {
		args = append(args, "802-11-wireless.hidden", "yes")
	}
	if c.p.Security != Open {
		args = append(args, "802-11-wireless-security.key-mgmt", c.p.Security)
	}
	b, err := nmWriter{y}.offline(ctx, nil, args...)
	if err != nil {
		return err
	}
	text := string(b)
	if c.p.Password != "" {
		const head = "[wifi-security]\n"
		if !strings.Contains(text, head) {
			return errors.New("NetworkManager prepared no place for the password")
		}
		text = strings.Replace(text, head, head+"psk="+escape(c.p.Password)+"\n", 1)
	}
	c.body = []byte(text)
	return nil
}

func (c *wifiConnect) uuid() string {
	if c.p.UUID != "" {
		return c.p.UUID
	}
	return ownUUID("wifi " + c.p.SSID)
}

func (c *wifiConnect) Apply(ctx context.Context, env *operation.Env) error {
	y := system(env)
	if c.file != "" {
		if err := env.FS.WriteAtomic(c.file, c.body, fsx.Meta{Mode: 0o600, UID: os.Geteuid(), GID: os.Getegid()}); err != nil {
			return err
		}
		if _, err := y.run(ctx, nil, "nmcli", "connection", "load", env.FS.Host(c.file)); err != nil {
			return err
		}
	}
	out, err := y.run(ctx, nil, "nmcli", "--wait", "60", "connection", "up", "uuid", c.uuid(), "ifname", c.p.Device)
	if err != nil && (strings.Contains(out, "ecrets were required") || strings.Contains(out, "assword")) {
		return errors.New("the network did not accept the password")
	}
	return err
}

func (c *wifiConnect) Verify(ctx context.Context, env *operation.Env) error {
	return system(env).await(ctx, c.p.Device, func(l *Link) error {
		if l.UUID != c.uuid() || !l.Carrier {
			return fmt.Errorf("%s is not connected", l.Name)
		}
		if len(l.Addresses) == 0 {
			return fmt.Errorf("%s got no address from the network", l.Name)
		}
		return nil
	})
}

// await waits until a link is as wanted.
func (s System) await(ctx context.Context, name string, f func(*Link) error) error {
	var err error
	for end := time.Now().Add(patience); ; time.Sleep(pause) {
		var o *Overview
		if o, err = s.Look(ctx); err == nil {
			if l := o.Link(name); l != nil {
				err = f(l)
			} else {
				err = fmt.Errorf("%s is missing", name)
			}
		}
		if err == nil || time.Now().After(end) {
			return err
		}
	}
}

func (c *wifiConnect) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	y := system(env)
	if err := c.AtStart(ctx, env); err != nil {
		return err
	}
	if c.p.UUID == "" {
		if _, err := y.run(ctx, nil, "nmcli", "connection", "reload"); err != nil {
			return err
		}
	}
	return y.resume(ctx, c.p.Device, c.p.Previous)
}

// resume brings back the connection a link had, or none.
func (s System) resume(ctx context.Context, device, previous string) error {
	if previous != "" {
		_, err := s.run(ctx, nil, "nmcli", "--wait", "60", "connection", "up", "uuid", previous, "ifname", device)
		return err
	}
	o, err := s.Look(ctx)
	if err != nil {
		return err
	}
	if l := o.Link(device); l == nil || l.UUID == "" {
		return nil
	}
	_, err = s.run(ctx, nil, "nmcli", "--wait", "30", "device", "disconnect", device)
	return err
}

func (c *wifiConnect) VerifyUndo(ctx context.Context, env *operation.Env) error {
	if c.p.UUID == "" && env.FS.Exists(wifiFile(c.p.SSID)) {
		return errors.New("the new connection is still stored")
	}
	return system(env).was(ctx, c.p.Device, c.p.Previous)
}

func (s System) was(ctx context.Context, device, previous string) error {
	return s.await(ctx, device, func(l *Link) error {
		if l.UUID != previous {
			return fmt.Errorf("%s does not have its previous connection", l.Name)
		}
		return nil
	})
}

// AtStart removes the new connection; NetworkManager then connects to one of
// the others by itself.
func (c *wifiConnect) AtStart(_ context.Context, env *operation.Env) error {
	if c.p.UUID != "" {
		return nil
	}
	return env.FS.Remove(wifiFile(c.p.SSID))
}

// What WifiSet does.
const (
	WifiDisconnect = "disconnect"
	WifiForget     = "forget"
	WifiOn         = "on"
	WifiOff        = "off"
)

// WifiSet changes the state of an adapter, or removes a stored connection.
type WifiSet struct {
	Action string `json:"action"`
	Device string `json:"device"`
	UUID   string `json:"uuid,omitempty"` // to forget
	// Previous is the connection to return to. DAST fills it in.
	Previous string `json:"previous,omitempty"`
}

type wifiSet struct{ p WifiSet }

func (*wifiSet) ID() string             { return WifiSetID }
func (*wifiSet) Level() operation.Level { return operation.Reversible }
func (c *wifiSet) ForTrial() any        { return c.p }
func (c *wifiSet) Validate(context.Context, *operation.Env) error {
	if !slices.Contains([]string{WifiDisconnect, WifiForget, WifiOn, WifiOff}, c.p.Action) {
		return fmt.Errorf("unknown action %q", c.p.Action)
	}
	if (c.p.Action == WifiForget) != (c.p.UUID != "") || c.p.UUID != "" && !uuidRE.MatchString(c.p.UUID) {
		return errors.New("only a stored connection can be removed")
	}
	return ValidName(c.p.Device)
}

func (c *wifiSet) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p, y := operation.Plan{}, system(env)
	o, l, err := y.adapter(ctx, c.p.Device)
	if err != nil {
		return p, err
	}
	radio, err := y.radio(ctx)
	if err != nil {
		return p, err
	}
	c.p.Previous = l.UUID
	p.State = operation.Fingerprint(l.UUID, radio)
	p.Undo = "the previous state returns"
	act := func(summary, what, detail string, cmd ...string) {
		p.Summary, p.Changes, p.Commands = summary, []operation.Change{{Subject: l.Name, Action: what, Detail: detail}}, []string{"nmcli " + strings.Join(cmd, " ")}
	}
	switch c.p.Action {
	case WifiDisconnect:
		act("Disconnect "+l.Name, "disconnect", l.Profile, "device", "disconnect", l.Name)
		if p.Nothing = l.UUID == ""; !p.Nothing {
			lockout(env, o, l.Name, &p)
		}
	case WifiOn:
		act("Switch Wi-Fi on", "switch on", "", "radio", "wifi", "on")
		if radio == "blocked" {
			return p, errors.New("a switch on the computer or a block (rfkill) turns Wi-Fi off; DAST cannot change that")
		}
		p.Nothing = radio == "on"
	case WifiOff:
		act("Switch Wi-Fi off", "switch off", "", "radio", "wifi", "off")
		if p.Nothing = radio != "on"; p.Nothing {
			return p, nil
		}
		for _, x := range o.Links {
			if x.Kind == "wifi" && len(o.Sessions(x.Name)) > 0 {
				lockout(env, o, x.Name, &p)
				break
			}
		}
	case WifiForget:
		i := slices.IndexFunc(o.Profiles, func(x Profile) bool { return x.UUID == c.p.UUID && x.Type == "wireless" })
		if i < 0 {
			return p, errors.New("this connection is no longer stored")
		}
		x := o.Profiles[i]
		if x.Device != "" && len(o.Sessions(x.Device)) > 0 {
			return p, errors.New("your SSH connection uses this network. Connect to another one first")
		}
		act(fmt.Sprintf("Remove the stored connection %q", x.Name), "remove connection", x.Name, "connection", "delete", "uuid", x.UUID)
		p.Undo, p.NoUndo = "", "DAST keeps no copy, because the file holds the password. To connect again you need to know it"
		p.Files = []operation.FileChange{{Path: x.File, Action: "delete", Secret: true}}
	}
	return p, nil
}

func (c *wifiSet) Apply(ctx context.Context, env *operation.Env) error {
	args := map[string][]string{
		WifiDisconnect: {"--wait", "30", "device", "disconnect", c.p.Device},
		WifiOn:         {"radio", "wifi", "on"}, WifiOff: {"radio", "wifi", "off"},
		WifiForget: {"--wait", "30", "connection", "delete", "uuid", c.p.UUID},
	}[c.p.Action]
	_, err := system(env).run(ctx, nil, "nmcli", args...)
	return err
}

func (c *wifiSet) Verify(ctx context.Context, env *operation.Env) error {
	y := system(env)
	switch c.p.Action {
	case WifiDisconnect:
		return y.was(ctx, c.p.Device, "")
	case WifiForget:
		return y.await(ctx, c.p.Device, func(*Link) error {
			o, err := y.Look(ctx)
			if err == nil && slices.ContainsFunc(o.Profiles, func(x Profile) bool { return x.UUID == c.p.UUID }) {
				err = errors.New("the connection is still stored")
			}
			return err
		})
	}
	return y.radioIs(ctx, c.p.Action)
}

func (s System) radioIs(ctx context.Context, want string) error {
	r, err := s.radio(ctx)
	if err == nil && r != want {
		err = fmt.Errorf("the radio is %s", r)
	}
	return err
}

func (c *wifiSet) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	y := system(env)
	switch c.p.Action {
	case WifiOn, WifiOff:
		if _, err := y.run(ctx, nil, "nmcli", "radio", "wifi", c.opposite()); err != nil {
			return err
		}
		if c.p.Action == WifiOn {
			return nil
		}
		// The adapter needs a moment before it can connect.
		_ = y.await(ctx, c.p.Device, func(l *Link) error {
			r, err := y.nmcli(ctx, "DEVICE,STATE", "device")
			if err == nil && slices.ContainsFunc(r, func(x []string) bool { return x[0] == l.Name && x[1] == "unavailable" }) {
				err = errors.New("not ready")
			}
			return err
		}) // if it never gets ready, resume says why
	}
	return y.resume(ctx, c.p.Device, c.p.Previous)
}

func (c *wifiSet) opposite() string {
	if c.p.Action == WifiOn {
		return WifiOff
	}
	return WifiOn
}

func (c *wifiSet) VerifyUndo(ctx context.Context, env *operation.Env) error {
	y := system(env)
	if c.p.Action == WifiOn {
		return y.radioIs(ctx, WifiOff)
	}
	return y.was(ctx, c.p.Device, c.p.Previous)
}

// nmState is where NetworkManager keeps whether the radio is on.
const nmState = "/var/lib/NetworkManager/NetworkManager.state"

// AtStart switches the radio on again. Everything else starts as usual.
func (c *wifiSet) AtStart(_ context.Context, env *operation.Env) error {
	if c.p.Action != WifiOff {
		return nil
	}
	b, err := env.FS.ReadFile(nmState)
	if err != nil {
		return err
	}
	m, err := env.FS.MetaOf(nmState)
	if err != nil {
		return err
	}
	return env.FS.WriteAtomic(nmState, []byte(strings.Replace(string(b), "WirelessEnabled=false", "WirelessEnabled=true", 1)), m)
}
