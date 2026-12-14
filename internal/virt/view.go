package virt

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/packages"
)

// View is everything DAST knows about virtualization on this computer.
type View struct {
	Host    Host   `json:"host"`
	Parts   []Part `json:"parts,omitempty"`
	Daemon  Daemon `json:"daemon"`
	Version string `json:"version,omitempty"`
	// Asked is set if libvirt itself answered. Without it, everything comes
	// from its files, because asking would have started it.
	Asked    bool      `json:"asked,omitempty"`
	Trouble  string    `json:"trouble,omitempty"`
	Members  []string  `json:"members,omitempty"` // of the group libvirt
	Machines []Machine `json:"machines,omitempty"`
	Pools    []Pool    `json:"pools,omitempty"`
	Networks []Network `json:"networks,omitempty"`
	Others   []Other   `json:"others,omitempty"`
	Notes    []string  `json:"notes,omitempty"`
}

// Part is an installed package that belongs to virtualization.
type Part struct {
	Package string `json:"package"`
	Version string `json:"version"`
}

// Other is a machine that belongs to a single user.
type Other struct {
	User string `json:"user"`
	Name string `json:"name"`
}

// States of a machine.
const (
	Running = "running"
	Paused  = "paused"
	Ending  = "shutting down"
	Off     = "off"
	Crashed = "crashed"
	Asleep  = "asleep"
)

// Config is how a machine is, or will be at its next start.
type Config struct {
	Type     string    `json:"type"` // kvm or qemu
	Arch     string    `json:"arch,omitempty"`
	Model    string    `json:"model,omitempty"` // the imitated mainboard
	CPUs     int       `json:"cpus"`
	MaxCPUs  int       `json:"max_cpus"`
	Sockets  int       `json:"sockets,omitempty"`
	Cores    int       `json:"cores,omitempty"`
	Threads  int       `json:"threads,omitempty"`
	CPU      string    `json:"cpu,omitempty"`
	Pins     []string  `json:"pins,omitempty"` // "0: 2" and the like
	Memory   int64     `json:"memory"`
	Max      int64     `json:"max"`
	Balloon  bool      `json:"balloon,omitempty"`
	Huge     bool      `json:"huge,omitempty"`
	Disks    []Disk    `json:"disks,omitempty"`
	NICs     []NIC     `json:"nics,omitempty"`
	Firmware string    `json:"firmware"` // bios, uefi or secure
	NVRAM    string    `json:"nvram,omitempty"`
	NVFormat string    `json:"nvram_format,omitempty"`
	TPM      string    `json:"tpm,omitempty"`
	Displays []Display `json:"displays,omitempty"`
	Serial   bool      `json:"serial,omitempty"`
	Agent    bool      `json:"agent,omitempty"` // a channel for the guest agent
	Boot     []string  `json:"boot,omitempty"`  // targets of disks and addresses of cards
	// Passed are devices and directories of this computer that it uses.
	Passed []string `json:"passed,omitempty"`
}

// Firmware kinds.
const (
	BIOS   = "bios"
	UEFI   = "uefi"
	Secure = "secure"
)

// Disk is a disk or drive of a machine.
type Disk struct {
	Target   string `json:"target"`
	Device   string `json:"device"` // disk, cdrom, floppy or lun
	Bus      string `json:"bus,omitempty"`
	Type     string `json:"type"`           // file, block, volume, network ...
	Path     string `json:"path,omitempty"` // "" for an empty drive
	Pool     string `json:"pool,omitempty"`
	Volume   string `json:"volume,omitempty"`
	Format   string `json:"format,omitempty"`
	ReadOnly bool   `json:"read_only,omitempty"`
	Shared   bool   `json:"shared,omitempty"`
	// Seed marks the data for the first start of cloud-init.
	Seed bool `json:"seed,omitempty"`
	Boot int  `json:"boot,omitempty"`
	// Size is what the machine sees, Used what it takes here; -1 if unknown.
	Size int64 `json:"size"`
	Used int64 `json:"used"`
	// Missing is set if the file is not there any more.
	Missing bool `json:"missing,omitempty"`
}

// Writable tells whether the disk holds data of the machine.
func (d Disk) Writable() bool {
	return (d.Device == "disk" || d.Device == "lun") && !d.ReadOnly && (d.Path != "" || d.Volume != "" || d.Type == "network")
}

// NIC is a network card of a machine.
type NIC struct {
	MAC    string `json:"mac"`
	Type   string `json:"type"` // network, bridge, direct, user ...
	Source string `json:"source,omitempty"`
	Model  string `json:"model,omitempty"`
	VLAN   string `json:"vlan,omitempty"`
	Link   string `json:"link,omitempty"` // in this computer, while it runs
	// Addresses were given out by the network.
	Addresses []string `json:"addresses,omitempty"`
}

// Display is a way to see the screen of a machine.
type Display struct {
	Type     string `json:"type"`
	Listen   string `json:"listen,omitempty"`
	Port     int    `json:"port,omitempty"`
	TLS      int    `json:"tls,omitempty"`
	Password bool   `json:"password,omitempty"`
}

// Local tells whether only this computer reaches it.
func (d Display) Local() bool {
	if d.Listen == "" || d.Listen == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(d.Listen)
	return err == nil && a.IsLoopback()
}

// Machine is a virtual machine.
type Machine struct {
	UUID  string `json:"uuid"`
	Name  string `json:"name"`
	State string `json:"state"`
	// Persistent machines stay after they are switched off.
	Persistent bool   `json:"persistent,omitempty"`
	Autostart  bool   `json:"autostart,omitempty"`
	Saved      bool   `json:"saved,omitempty"` // its memory is on the disk
	Snapshots  int    `json:"snapshots,omitempty"`
	System     string `json:"system,omitempty"` // ID in the libosinfo database
	// Next is the stored definition. Now is set while the machine runs.
	Next Config  `json:"next"`
	Now  *Config `json:"now,omitempty"`
	Use  *Usage  `json:"use,omitempty"`
	// Damaged says why the definition cannot be read.
	Damaged string `json:"damaged,omitempty"`

	def, live *node
}

// Active tells whether the machine has a running QEMU.
func (m Machine) Active() bool { return m.State != Off && m.State != Crashed }

// Current is the configuration that counts now.
func (m Machine) Current() Config {
	if m.Now != nil {
		return *m.Now
	}
	return m.Next
}

// Usage is what a machine uses at the moment. Times and amounts only grow;
// the difference of two moments is the present use.
type Usage struct {
	CPU      int64 `json:"cpu"` // nanoseconds
	Memory   int64 `json:"memory"`
	Resident int64 `json:"resident"` // what QEMU takes of this computer
	Read     int64 `json:"read"`
	Written  int64 `json:"written"`
	Received int64 `json:"received"`
	Sent     int64 `json:"sent"`
}

// Find returns a machine by its UUID.
func (v View) Find(uuid string) (Machine, bool) {
	i := slices.IndexFunc(v.Machines, func(m Machine) bool { return m.UUID == uuid })
	if i < 0 {
		return Machine{}, false
	}
	return v.Machines[i], true
}

var packageNames = []string{"qemu-system-x86", "qemu-system-arm", "qemu-utils", "libvirt-daemon-system", "libvirt-daemon", "libvirt-clients",
	"ovmf", "qemu-efi-aarch64", "swtpm", "swtpm-tools", "osinfo-db", "dnsmasq-base", "libvirt-daemon-driver-storage-logical", "virt-manager", "virtinst", "virt-viewer"}

// ViewParams chooses whether libvirt may be started to answer.
type ViewParams struct {
	Ask bool `json:"ask,omitempty"`
}

func look(ctx context.Context, env *operation.Env, ask bool) (v View, err error) {
	have, err := packages.APT{Run: env.Run, FS: env.FS}.Installed(ctx)
	if err != nil {
		return v, err
	}
	for _, n := range packageNames {
		if p, ok := have[n]; ok && p.Ready() {
			v.Parts = append(v.Parts, Part{n, p.Version})
		}
	}
	v.Host = lookHost(ctx, env)
	if v.Daemon, err = daemon(ctx, env); err != nil {
		return v, err
	}
	v.Members = members(env, "libvirt")
	for _, o := range others(env) {
		v.Others = append(v.Others, Other{o.user, clean(o.def.value("name"))})
	}
	if !v.Daemon.Known() {
		return v, nil
	}
	if v.Daemon.Running() || ask && v.Daemon.Socket {
		var c client
		if c, err = connect(ctx, env); err == nil {
			err = c.look(ctx, &v)
		}
		if err == nil {
			v.Asked = true
			return v, nil
		}
		v.Trouble = err.Error()
		v.Machines, v.Pools, v.Networks = nil, nil, nil
	}
	v.files(env)
	return v, nil
}

// look asks libvirt for everything.
func (c client) look(ctx context.Context, v *View) (err error) {
	if n, err := c.version(ctx); err == nil {
		v.Version = fmt.Sprintf("%d.%d", n/1000, n%1000)
	}
	if v.Machines, err = c.machines(ctx); err != nil {
		return err
	}
	if v.Networks, err = c.networks(ctx); err != nil {
		return err
	}
	if v.Pools, err = c.pools(ctx); err != nil {
		return err
	}
	for i := range v.Machines {
		m := &v.Machines[i]
		for _, x := range []*Config{&m.Next, m.Now} {
			if x == nil {
				continue
			}
			for j := range x.NICs {
				x.NICs[j].Addresses = leases(v.Networks, x.NICs[j])
			}
		}
	}
	return nil
}

func leases(l []Network, c NIC) (out []string) {
	for _, n := range l {
		if c.Type != "network" || n.Name != c.Source {
			continue
		}
		for _, x := range n.Leases {
			if strings.EqualFold(x.MAC, c.MAC) {
				out = addOnce(out, x.Address)
			}
		}
	}
	return
}

var states = map[string]string{"1": Running, "2": Running, "3": Paused, "4": Ending, "5": Off, "6": Crashed, "7": Asleep}

func (c client) machines(ctx context.Context) (out []Machine, err error) {
	all, err := c.set(ctx, "list", "--all", "--uuid")
	if err != nil || len(all) == 0 {
		return nil, err
	}
	flags := map[string]map[string]bool{}
	for _, f := range []string{"--persistent", "--autostart", "--with-managed-save", "--with-snapshot"} {
		if flags[f], err = c.set(ctx, "list", "--all", "--uuid", f); err != nil {
			return nil, err
		}
	}
	for id := range all {
		m, err := c.machine(ctx, id)
		if missing(err) {
			continue // removed a moment ago
		}
		if err != nil {
			return nil, err
		}
		m.Persistent, m.Autostart, m.Saved = flags["--persistent"][id], flags["--autostart"][id], flags["--with-managed-save"][id]
		if flags["--with-snapshot"][id] {
			l, err := c.out(ctx, "snapshot-list", "--domain", id, "--name")
			if err != nil {
				return nil, err
			}
			m.Snapshots = len(lines(l))
		}
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b Machine) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.Name, b.Name))
	})
	return out, nil
}

// machine reads one machine, without the facts that come from lists.
func (c client) machine(ctx context.Context, id string) (m Machine, err error) {
	m.UUID = id
	s, err := c.out(ctx, "domstats", "--raw", "--nowait", "--state", "--cpu-total", "--balloon", "--block", "--interface", "--domain", id)
	if err != nil {
		return m, err
	}
	st := map[string]string{}
	for _, l := range lines(s) {
		if k, v, ok := strings.Cut(l, "="); ok {
			st[k] = v
		}
	}
	if m.State = states[st["state.state"]]; m.State == "" {
		return m, fmt.Errorf("libvirt does not say whether the machine %s runs", id)
	}
	// Only with this option the answer tells whether there are passwords. They
	// are forgotten again right here.
	if m.def, err = c.xml(ctx, "dumpxml", "--inactive", "--security-info", "--domain", id); err != nil {
		return m, err
	}
	m.read()
	if m.Active() {
		if m.live, err = c.xml(ctx, "dumpxml", "--security-info", "--domain", id); err != nil {
			return m, err
		}
		now := config(m.live)
		m.Now = &now
		u := Usage{CPU: number(st["cpu.time"]), Memory: number(st["balloon.current"]) << 10, Resident: number(st["balloon.rss"]) << 10}
		for i := range number(st["block.count"]) {
			k := fmt.Sprintf("block.%d.", i)
			u.Read, u.Written = u.Read+number(st[k+"rd.bytes"]), u.Written+number(st[k+"wr.bytes"])
			for j := range now.Disks {
				if d := &now.Disks[j]; d.Target == st[k+"name"] && st[k+"capacity"] != "" {
					d.Size, d.Used = number(st[k+"capacity"]), number(st[k+"physical"])
				}
			}
		}
		for i := range number(st["net.count"]) {
			k := fmt.Sprintf("net.%d.", i)
			u.Received, u.Sent = u.Received+number(st[k+"rx.bytes"]), u.Sent+number(st[k+"tx.bytes"])
		}
		m.Use = &u
	}
	for _, d := range [][]Disk{m.Next.Disks, m.Current().Disks} {
		for i := range d {
			c.measure(&d[i])
		}
	}
	return m, nil
}

// read fills in what the definition says.
func (m *Machine) read() {
	m.Name, m.Next = clean(m.def.value("name")), config(m.def)
	for _, o := range m.def.all("metadata/libosinfo:libosinfo/libosinfo:os") {
		m.System = clean(o.get("id"))
	}
}

// measure looks at the file of a disk.
func (c client) measure(d *Disk) {
	if d.Type != "file" || d.Path == "" {
		return
	}
	st, err := c.env.FS.Stat(d.Path)
	if d.Missing = errors.Is(err, fs.ErrNotExist); err == nil {
		d.Used = allocated(st)
		if d.Format == "raw" {
			d.Size = st.Size()
		}
	}
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// config reads a definition.
func config(n *node) (c Config) {
	c.Type, c.Arch, c.Model = n.get("type"), n.at("os/type").get("arch"), clean(n.at("os/type").get("machine"))
	c.MaxCPUs = atoi(n.value("vcpu"))
	if c.CPUs = atoi(n.at("vcpu").get("current")); c.CPUs == 0 {
		c.CPUs = c.MaxCPUs
	}
	t := n.at("cpu/topology")
	c.Sockets, c.Cores, c.Threads = atoi(t.get("sockets")), atoi(t.get("cores")), atoi(t.get("threads"))
	if c.CPU = n.at("cpu").get("mode"); c.CPU == "custom" || c.CPU == "" {
		c.CPU = clean(n.value("cpu/model"))
	}
	if s := n.at("vcpu").get("cpuset"); s != "" {
		c.Pins = append(c.Pins, "all: "+clean(s))
	}
	for _, p := range n.all("cputune/vcpupin") {
		c.Pins = append(c.Pins, clean(p.get("vcpu")+": "+p.get("cpuset")))
	}
	c.Max = size(n.at("memory"))
	if c.Memory = size(n.at("currentMemory")); c.Memory == 0 {
		c.Memory = c.Max
	}
	c.Huge = n.at("memoryBacking/hugepages") != nil
	seeds := map[string]bool{}
	for _, s := range n.all("metadata/" + ownTag) {
		seeds[s.get("seed")] = s.get("seed") != ""
	}
	for _, d := range n.all("devices/disk") {
		x := Disk{Target: d.at("target").get("dev"), Device: d.get("device"), Bus: d.at("target").get("bus"), Type: d.get("type"), Format: d.at("driver").get("type"),
			ReadOnly: d.at("readonly") != nil, Shared: d.at("shareable") != nil, Boot: atoi(d.at("boot").get("order")), Size: -1, Used: -1}
		if x.Device == "" {
			x.Device = "disk"
		}
		x.ReadOnly = x.ReadOnly || x.Device == "cdrom"
		s := d.at("source")
		switch x.Type {
		case "file":
			x.Path = s.get("file")
		case "block":
			x.Path = s.get("dev")
		case "volume":
			x.Pool, x.Volume = s.get("pool"), s.get("volume")
		case "dir", "nvme", "vhostuser", "vhostvdpa":
			x.Path = s.get("dir") + s.get("path")
		}
		x.Seed = x.Path != "" && seeds[x.Path]
		c.Disks = append(c.Disks, x)
	}
	for _, d := range n.all("devices/interface") {
		x := NIC{MAC: d.at("mac").get("address"), Type: d.get("type"), Model: d.at("model").get("type"), Link: d.at("target").get("dev")}
		s := d.at("source")
		x.Source = clean(orElse(s.get("network"), s.get("bridge"))) // a running one has both
		if x.Type == "direct" {
			x.Source = clean(s.get("dev"))
		}
		var tags []string
		for _, t := range d.all("vlan/tag") {
			tags = append(tags, clean(t.get("id")))
		}
		x.VLAN = strings.Join(tags, ",")
		c.NICs = append(c.NICs, x)
	}
	c.Firmware = BIOS
	l := n.at("os/loader")
	if n.at("os").get("firmware") == "efi" || l.get("type") == "pflash" {
		c.Firmware = UEFI
		keys := l.get("secure") == "yes"
		for _, f := range n.all("os/firmware/feature") {
			if f.get("name") == "enrolled-keys" {
				keys = keys && f.get("enabled") == "yes"
			}
		}
		if keys {
			c.Firmware = Secure
		}
		c.NVRAM = n.value("os/nvram")
		if c.NVFormat = n.at("os/nvram").get("format"); c.NVFormat == "" {
			c.NVFormat = "raw"
		}
	}
	if t := n.at("devices/tpm"); t != nil {
		if c.TPM = t.at("backend").get("version"); t.at("backend").get("type") != "emulator" {
			c.TPM = "of this computer"
		} else if c.TPM == "" {
			c.TPM = "2.0"
		}
	}
	for _, g := range n.all("devices/graphics") {
		x := Display{Type: clean(g.get("type")), Listen: clean(g.get("listen")), Port: atoi(g.get("port")), TLS: atoi(g.get("tlsPort")), Password: g.get("passwd") != ""}
		if l := g.at("listen"); l != nil && l.get("type") != "address" {
			x.Listen = ""
		}
		if x.Type == "vnc" || x.Type == "spice" || x.Type == "rdp" {
			c.Displays = append(c.Displays, x)
		}
	}
	c.Serial = n.at("devices/serial") != nil || slices.ContainsFunc(n.all("devices/console"), func(x *node) bool { return x.get("type") == "pty" })
	c.Agent = slices.ContainsFunc(n.all("devices/channel/target"), func(x *node) bool { return x.get("name") == agentName })
	c.Balloon = n.at("devices/memballoon").get("model") != "none"
	for _, b := range n.all("os/boot") {
		c.Boot = append(c.Boot, clean(b.get("dev")))
	}
	places := map[int]string{}
	for _, d := range n.all("devices/disk") {
		places[atoi(d.at("boot").get("order"))] = clean(d.at("target").get("dev"))
	}
	for _, d := range n.all("devices/interface") {
		places[atoi(d.at("boot").get("order"))] = clean(d.at("mac").get("address"))
	}
	for _, i := range slices.Sorted(maps.Keys(places)) {
		if i > 0 {
			c.Boot = append(c.Boot, places[i])
		}
	}
	for _, h := range n.all("devices/hostdev") {
		c.Passed = append(c.Passed, "a "+clean(h.get("type"))+" device")
	}
	for _, f := range n.all("devices/filesystem") {
		c.Passed = append(c.Passed, "the directory "+clean(f.at("source").get("dir")))
	}
	return c
}

// ownTag is the note that DAST leaves in the metadata of a machine.
const (
	ownTag    = "dast:machine"
	ownSpace  = "https://github.com/germanloera/dast"
	agentName = "org.qemu.guest_agent.0"
)

// --- files, while libvirt rests

// files reads the definitions without libvirt.
func (v *View) files(env *operation.Env) {
	read := func(p string) *node {
		b, err := env.FS.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		var n *node
		if err == nil {
			n, err = parseXML(string(b))
		}
		if err != nil {
			v.Notes = append(v.Notes, p+": "+err.Error())
		}
		return n
	}
	auto := func(p string) bool {
		_, err := env.FS.Lstat(path.Join(path.Dir(p), "autostart", path.Base(p)))
		return err == nil
	}
	for _, p := range env.FS.Glob(machineDir + "/*.xml") {
		n := read(p)
		if n == nil {
			continue
		}
		name := strings.TrimSuffix(path.Base(p), ".xml")
		m := Machine{UUID: n.value("uuid"), State: Off, Persistent: true, Autostart: auto(p), Saved: env.FS.Exists(path.Join(saveDir, name+".save")), def: n,
			Snapshots: len(env.FS.Glob("/var/lib/libvirt/qemu/snapshot/" + quoteGlob(name) + "/*.xml"))}
		m.read()
		// QEMU goes on without libvirt.
		if pid := env.FS.ReadString(path.Join(runDir, name+".pid")); pid != "" && env.FS.Exists("/proc/"+pid+"/cmdline") {
			m.State = Running
		}
		v.Machines = append(v.Machines, m)
	}
	for _, p := range env.FS.Glob(networkDir + "/*.xml") {
		if n := read(p); n != nil {
			x := network(n)
			x.Autostart = auto(p)
			x.Active = x.Bridge != "" && x.Kind != Bridged && env.FS.Exists("/sys/class/net/"+x.Bridge)
			v.Networks = append(v.Networks, x)
		}
	}
	for _, p := range env.FS.Glob(poolDir + "/*.xml") {
		if n := read(p); n != nil {
			x := pool(n)
			x.Autostart, x.Capacity, x.Available = auto(p), -1, -1
			v.Pools = append(v.Pools, x)
		}
	}
}

func quoteGlob(s string) string {
	return strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`).Replace(s)
}

// definition of a machine that libvirt for the system does not manage.
type foreign struct {
	user, file string
	def        *node
}

// others finds the machines of single users. Damaged files are left out here;
// before something is deleted, they count.
func others(env *operation.Env) (out []foreign) {
	l, _ := session(env)
	return l
}

func session(env *operation.Env) (out []foreign, err error) {
	for _, l := range strings.Split(env.FS.ReadString("/etc/passwd"), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 6 || !path.IsAbs(f[5]) || f[5] == "/" {
			continue
		}
		for _, p := range env.FS.Glob(quoteGlob(path.Join(f[5], ".config/libvirt/qemu")) + "/*.xml") {
			if slices.ContainsFunc(out, func(o foreign) bool { return o.file == p }) {
				continue
			}
			b, rerr := env.FS.ReadFile(p)
			var n *node
			if rerr == nil {
				n, rerr = parseXML(string(b))
			}
			if rerr != nil {
				err = errors.Join(err, fmt.Errorf("%s: %w", p, rerr))
				continue
			}
			out = append(out, foreign{clean(f[0]), p, n})
		}
	}
	return
}

// stateOf is a fingerprint of a machine. Use and addresses move by themselves
// and are left out. Passwords only enter it as a checksum.
func stateOf(m Machine) string {
	return operation.Fingerprint(m.UUID, m.State, m.def.canon(), fmt.Sprint(m.Autostart, m.Saved, m.Snapshots, m.Persistent))
}

func encode(v any) string {
	b, _ := json.Marshal(v) // plain data cannot fail
	return string(b)
}

// bits turns a netmask into the length of a prefix.
func bits(mask string) int {
	m := net.ParseIP(mask).To4()
	if m == nil {
		return -1
	}
	n, _ := net.IPMask(m).Size()
	return n
}
