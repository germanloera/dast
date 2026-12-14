package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/permissions"
	"github.com/germanloera/dast/internal/services"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

func (a *App) dockerView(sizes bool) (docker.View, bool) {
	return query[docker.View](a, docker.ViewID, docker.ViewParams{Sizes: sizes})
}

// containerTile leads from the dashboard to Docker, or to what there is else.
func (a *App) containerTile() {
	for _, e := range a.report.Containers.Engines {
		if e.Name != "Docker" {
			continue
		}
		a.docker()
		return
	}
	openSection("containers")(a)
}

func (a *App) docker() {
	for {
		v, ok := a.dockerView(false)
		if !ok {
			return
		}
		var m menuItems
		if v.Engine != nil {
			running := 0
			for _, c := range v.Containers {
				if c.Running() {
					running++
				}
			}
			m.add("Containers", fmt.Sprintf("%d, %d of them running", len(v.Containers), running), a.containers)
			m.add("Images", fmt.Sprint(len(v.Images)), a.images)
			m.add("Volumes", fmt.Sprint(len(v.Volumes)), a.volumes)
			m.add("Networks", fmt.Sprint(len(v.Networks)), a.dockerNetworks)
			m.add("Compose projects", fmt.Sprint(len(v.Projects)), a.projects)
		}
		if v.Known && !v.Podman {
			m.add("Security check", auditState(v), a.audit)
			m.add("Start and stop Docker", v.Service.Active+", "+v.Service.Startup, func() { a.dockerService(v) })
			m.add("Settings", "logs, addresses, DNS, restarts", func() { a.dockerSettings(v) })
		}
		if !v.Podman && !v.Snap && (v.Has("engine") || !v.Known) && !(v.Has("engine") && v.Has("compose") && v.Has("buildx")) {
			label := "Install Docker"
			if v.Has("engine") {
				label = "Install more"
			}
			m.add(label, "from the repositories of this system", func() { a.dockerInstall(v) })
		}
		m.add("Details", "", func() { a.UI.Show(dockerDocument(v)) })
		if len(v.Parts) > 0 {
			m.add("Remove Docker", "images, containers and volumes stay on the disk", func() { a.change(docker.RemoveID, "Remove", struct{}{}) })
		}
		if !a.choose("Docker Management", dockerState(v), m) {
			return
		}
	}
}

func dockerState(v docker.View) string {
	s := "Docker is not installed."
	switch {
	case v.Podman:
		return "This computer uses Podman, which only imitates Docker. DAST does not manage Podman."
	case v.Snap && !v.Known:
		return "Docker is installed as a snap. DAST manages only Docker from packages."
	case v.Engine != nil:
		s = "Docker " + v.Engine.Version + " runs."
		if v.Engine.Swarm {
			s += " This computer is part of a swarm, which DAST does not manage."
		}
	case v.Trouble != "":
		s = "Docker runs, but: " + v.Trouble + "."
	case v.Known:
		s = "Docker is installed, but does not run (" + v.Service.Active + ")."
		if v.Service.Socket {
			s += " The next program that needs it starts it."
		}
	}
	if len(v.Alone) > 0 {
		s += " These users have a Docker of their own, which is not shown here: " + strings.Join(v.Alone, ", ") + "."
	}
	if len(v.Notes) > 0 {
		s += " " + strings.Join(v.Notes, " ")
	}
	return s
}

func dockerDocument(v docker.View) ui.Document {
	var b, p, n ui.Block
	b.Add("State", "%s", dockerState(v))
	if v.Known {
		b.Add("With the computer", "%s", v.Service.Startup)
	}
	if e := v.Engine; e != nil {
		b.Add("Interface", "version %s", e.API)
		b.Add("Storage", "%s in %s", e.Storage, e.Root)
		b.Add("Logs of containers", "%s", e.LogDriver)
		b.Add("During its restart", "%s", map[bool]string{true: "containers go on", false: "containers stop"}[e.LiveRestore])
		b.Add("Protection", "%s", orDash(strings.Join(e.Security, ", ")))
		for _, w := range e.Warnings {
			b.Add("It says", "%s", w)
		}
	}
	if v.SocketMode != "" {
		b.Add("Socket", "/run/docker.sock, %s", v.SocketMode)
	}
	b.Add("Group docker", "%s", orNone(v.Members))
	for _, l := range v.TCP {
		b.Add("On the network", "%s, %s", l.Address, map[bool]string{true: "clients are checked", false: "for everybody"}[l.TLS])
	}
	p.Heading = "Packages"
	if v.Origin != "" {
		p.Add("From", "%s", v.Origin)
	}
	for _, x := range v.Parts {
		p.Add(x.Package, "%s", x.Version)
	}
	if v.Damaged != "" {
		n.Heading = "Settings"
		n.Add("!", "%s", v.Damaged)
	}
	return ui.Document{Title: "Docker", Blocks: nonEmpty(b, p, n)}
}

func (a *App) dockerInstall(v docker.View) {
	var items []ui.Item
	var roles []string
	for _, x := range []struct{ role, label, detail string }{{"compose", "Compose", "starts several containers from one file"}, {"buildx", "Buildx", "builds images; DAST itself does not need it"}} {
		if !v.Has(x.role) {
			items, roles = append(items, ui.Item{Label: x.label, Detail: x.detail}), append(roles, x.role)
		}
	}
	on := make([]bool, len(items))
	if len(on) > 0 && !v.Has("compose") {
		on[0] = true
	}
	if on, ok := a.UI.Checklist("What comes with Docker?", "Choose what is installed in addition.", items, on); ok {
		p := docker.InstallParams{}
		for i, r := range roles {
			p.Compose = p.Compose || r == "compose" && on[i]
			p.Buildx = p.Buildx || r == "buildx" && on[i]
		}
		a.change(docker.InstallID, "Install", p)
	}
}

func (a *App) dockerService(v docker.View) {
	var m menuItems
	add := func(label, detail, action string) {
		m.add(label, detail, func() { a.change(docker.ServiceID, label, docker.ServiceParams{Action: action}) })
	}
	if v.Service.Running() || v.Service.Socket {
		add("Stop", "also ends the containers", services.Stop)
		add("Restart", "", services.Restart)
	}
	if !v.Service.Running() {
		add("Start", "", services.Start)
	}
	if strings.HasPrefix(v.Service.Startup, "enabled") {
		add("Do not start with the computer", "", services.Disable)
	} else {
		add("Start with the computer", "", services.Enable)
	}
	a.choose("Start and stop Docker", dockerState(v), m)
}

func (a *App) dockerSettings(v docker.View) {
	if v.Damaged != "" {
		a.message("Settings", v.Damaged)
		return
	}
	s := v.Settings
	pools := ""
	if len(s.Pools) > 0 {
		pools = docker.PoolWords(s.Pools)
	}
	size, files := s.LogSize, s.LogFiles
	if size > 0 && files == 0 {
		files = 1
	}
	f, ok := a.UI.Form("Settings of Docker", "Every change is tried out. If Docker does not start with it, the old settings return.", []ui.Field{
		{Label: "Size of a log", Value: strconv.Itoa(size), Help: "MiB for each file of the log of a container, 0 for no limit. 10 is usual", Check: validation.IntRange(0, 10000)},
		{Label: "Files per log", Value: strconv.Itoa(files), Help: "how many files are kept for each container. 3 is usual", Check: validation.IntRange(0, 100)},
		{Label: "Go on during a restart", Value: yesNo(s.LiveRestore), Options: []string{"no", "yes"}, Help: "containers keep running while Docker restarts, for example for an update"},
		{Label: "Addresses for networks", Value: pools, Help: "ranges for new networks, such as 10.200.0.0/16 /24. Empty: Docker chooses", Check: func(s string) error { _, err := docker.ParsePools(s); return err }},
		{Label: "DNS servers", Value: strings.Join(s.DNS, " "), Help: "for containers, separated by spaces. Empty: those of this computer", Check: func(s string) error {
			for _, x := range strings.Fields(s) {
				if err := docker.ValidDNS(x); err != nil {
					return err
				}
			}
			return nil
		}},
	})
	if !ok {
		return
	}
	n := docker.Settings{LiveRestore: f[2] == "yes", DNS: strings.Fields(f[4])}
	n.LogSize, _ = strconv.Atoi(f[0]) // checked by the form
	n.LogFiles, _ = strconv.Atoi(f[1])
	if n.Pools, _ = docker.ParsePools(f[3]); n.LogSize == 0 {
		n.LogFiles = 0
	}
	if n.LogSize == s.LogSize && n.LogFiles == files {
		n.LogFiles = s.LogFiles
	}
	a.change(docker.SettingsID, "Save", n)
}

// --- containers

func containerState(c docker.Container) string {
	s := c.Status
	if c.Health != "" && c.Running() {
		s += ", " + c.Health
	}
	if c.Status == "exited" {
		s = fmt.Sprintf("ended with code %d", c.ExitCode)
	}
	return s
}

func (a *App) containers() {
	for {
		v, ok := a.dockerView(false)
		if !ok {
			return
		}
		var m menuItems
		for _, c := range v.Containers {
			detail := containerState(c) + "  " + c.Image
			if c.Project != "" {
				detail += "  (" + c.Project + ")"
			}
			m.add(c.Name, detail, func() { a.container(c.ID) })
		}
		m.add("Create a container", "", func() { a.newContainer("") })
		if len(v.Containers) > 1 {
			m.add("Messages of all", "", func() {
				var ids []string
				for _, c := range v.Containers[:min(50, len(v.Containers))] {
					ids = append(ids, c.ID)
				}
				a.containerLogs("Messages of all containers", ids)
			})
		}
		if !a.choose("Containers", "", m) {
			return
		}
	}
}

func (a *App) container(id string) {
	for {
		v, ok := a.dockerView(false)
		if !ok {
			return
		}
		c, ok := v.Find(id)
		if !ok {
			return // it was removed
		}
		var m menuItems
		do := func(label, detail, action string) {
			m.add(label, detail, func() { a.change(docker.ActionID, label, docker.ActionParams{ID: id, Action: action}) })
		}
		m.add("Details", "", func() {
			if d, ok := query[docker.Details](a, docker.DetailsID, docker.IDParams{ID: id}); ok {
				a.UI.Show(containerDocument(v, d))
			}
		})
		m.add("Messages", "", func() { a.containerLogs("Messages of "+c.Name, []string{id}) })
		switch {
		case c.Status == "paused":
			do("Resume", "", docker.Resume)
			do("Stop", "", docker.Stop)
		case c.Running():
			do("Stop", "", docker.Stop)
			do("Restart", "", docker.Restart)
			do("Pause", "", docker.Pause)
		default:
			do("Start", "", docker.Start)
			m.add("Remove", "volumes with a name stay", func() { a.removeContainer(c) })
		}
		m.add("Start by itself and limits", "", func() { a.updateContainer(c) })
		m.add("Rename", "", func() {
			if f, ok := a.UI.Form("Rename "+c.Name, "", []ui.Field{{Label: "New name", Value: c.Name, Check: docker.ValidName}}); ok {
				a.change(docker.RenameID, "Rename", docker.RenameParams{ID: id, Name: f[0]})
			}
		})
		if !c.HostNet {
			m.add("Networks", networksOf(c), func() { a.connections(id) })
		}
		if len(c.Env) > 0 {
			m.add("Show the value of a variable", "", func() { a.variable(c) })
		}
		intro := capital(containerState(c)) + ", from " + c.Image + "."
		for _, p := range c.Points {
			intro += " Careful: " + p.Text + "."
		}
		if !a.choose("Container "+c.Name, intro, m) {
			return
		}
	}
}

func networksOf(c docker.Container) string {
	var l []string
	for _, n := range c.Networks {
		l = append(l, n.Network)
	}
	return orNone(l)
}

func (a *App) removeContainer(c docker.Container) {
	p := docker.ActionParams{ID: c.ID, Action: docker.Remove}
	if l := c.Anonymous(); len(l) > 0 {
		var t []string
		for _, m := range l {
			t = append(t, m.Target)
		}
		n, ok := a.UI.Menu("Remove "+c.Name, "The data of "+strings.Join(t, " and ")+" is in volumes without a name.",
			[]ui.Item{{Label: "Keep these volumes"}, {Label: "Delete them as well"}}, "Back")
		if !ok {
			return
		}
		p.Volumes = n == 1
	}
	a.change(docker.ActionID, "Remove", p)
}

func (a *App) updateContainer(c docker.Container) {
	policy := c.Restart
	if policy == "" {
		policy = "no"
	}
	cpus := ""
	if c.CPUs > 0 {
		cpus = docker.CPUs(c.CPUs)
	}
	f, ok := a.UI.Form("Start by itself and limits", "Docker can change a limit later, but not remove it.", append([]ui.Field{policyField(policy)}, limitFields(mib(c.Memory), cpus)...))
	if !ok {
		return
	}
	p := docker.UpdateParams{ID: c.ID, Restart: f[0]}
	if p.Memory = megabytes(f[1]); f[1] == mib(c.Memory) {
		p.Memory = c.Memory // it may not be a whole number
	}
	if p.CPUs = processors(f[2]); f[2] == cpus {
		p.CPUs = c.CPUs
	}
	a.change(docker.UpdateID, "Change", p)
}

func policyField(value string) ui.Field {
	return ui.Field{Label: "Start by itself", Value: value, Options: docker.Policies, Help: "on-failure: after failures; unless-stopped: also with the computer, unless stopped by hand; always: even then"}
}

func limitFields(memory, cpus string) []ui.Field {
	return []ui.Field{
		{Label: "Memory", Value: memory, Help: "the most it may use, in MiB. Empty for no limit", Check: optional(validation.IntRange(6, 1<<30))},
		{Label: "Processors", Value: cpus, Help: "the most it may use, such as 0.5 or 2. Empty for no limit", Check: optional(func(s string) error {
			if n, err := strconv.ParseFloat(s, 64); err != nil || !(n >= 0.01 && n <= 10000) {
				return errors.New("enter a number such as 0.5 or 2")
			}
			return nil
		})},
	}
}

func mib(n int64) string {
	if n == 0 {
		return ""
	}
	return strconv.FormatInt(n>>20, 10)
}

func megabytes(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n << 20 }

func processors(s string) int64 {
	n, _ := strconv.ParseFloat(s, 64) // checked by the form
	return int64(n*1e9 + 0.5)
}

func (a *App) variable(c docker.Container) {
	var items []ui.Item
	for _, n := range c.Env {
		items = append(items, ui.Item{Label: n})
	}
	n, ok := a.UI.Menu("Variables of "+c.Name, "The value appears on the screen. It may be a password, so make sure that nobody looks over your shoulder.", items, "Back")
	if !ok {
		return
	}
	if s, ok := query[string](a, docker.ValueID, docker.ValueParams{ID: c.ID, Name: c.Env[n]}); ok {
		var b ui.Block
		b.Add(c.Env[n], "%s", s)
		a.UI.Show(ui.Document{Title: "Value", Blocks: []ui.Block{b}})
	}
}

func mountSource(m docker.Mount) string {
	s := m.Source
	switch {
	case m.Type == "tmpfs":
		return "memory, lost when it stops"
	case m.Type == "volume" && m.Anonymous:
		s = "a volume without a name"
	case m.Type == "volume":
		s = "the volume " + m.Name
	}
	if m.Device != "" {
		s += ", which is " + m.Device
	}
	if m.ReadOnly {
		s += " (only reading)"
	}
	return s
}

func containerDocument(v docker.View, d docker.Details) ui.Document {
	c := d.Container
	var b, u ui.Block
	b.Add("State", "%s", containerState(c))
	if c.Error != "" {
		b.Add("Last error", "%s", c.Error)
	}
	b.Add("Image", "%s", c.Image)
	b.Add("Command", "%s", orDash(c.Command))
	b.Add("Started", "%s", orDash(c.Started))
	if !c.Running() {
		b.Add("Ended", "%s", orDash(c.Finished))
	}
	b.Add("Start by itself", "%s", docker.RestartWords(c.Restart))
	if c.Restarts > 0 {
		b.Add("Starts after failures", "%d", c.Restarts)
	}
	b.Add("Runs as", "%s", map[bool]string{true: "root", false: c.User}[c.User == ""])
	b.Add("Its own files", "%s", map[bool]string{true: "only for reading", false: "can be changed"}[c.ReadOnly])
	if d.Changed >= 0 {
		b.Add("Changed inside", "%d files or directories; they are lost with the container", d.Changed)
	}
	if c.AutoRemove {
		b.Add("When it ends", "it deletes itself")
	}
	if c.Project != "" {
		b.Add("Compose", "service %s of the project %s", c.Service, c.Project)
	}
	b.Add("ID", "%s", c.ID)
	u.Heading = "Use and limits"
	limit := func(s string) string {
		if s == "" || s == "0" {
			return "no limit"
		}
		return s
	}
	mem, cpu := limit(mib(c.Memory)), limit(docker.CPUs(c.CPUs))
	if c.Memory > 0 {
		mem += " MiB"
	}
	if x := d.Usage; x != nil {
		u.Add("Memory", "%s; limit: %s", ui.Bytes(x.Memory), mem)
		u.Add("Processors", "%.1f%% of one; limit: %s", x.CPU, cpu)
		u.Add("Network", "%s received, %s sent", ui.Bytes(x.Received), ui.Bytes(x.Sent))
	} else {
		u.Add("Memory", "limit: %s", mem)
		u.Add("Processors", "limit: %s", cpu)
	}
	risk := ui.Block{Heading: "Access to this computer"}
	for _, p := range c.Points {
		risk.Add("!", "%s", p.Text)
	}
	ports := ui.Block{Heading: "Ports", Headers: []string{"Port", "In the container", "Can be reached by"}}
	for _, p := range c.Ports {
		who, _ := p.Reach(v.Engine.Major())
		ports.Rows = append(ports.Rows, []string{fmt.Sprintf("%d/%s", p.Host, p.Proto), strconv.Itoa(p.Container), who})
	}
	places := ui.Block{Heading: "Files from outside", Headers: []string{"In the container", "Comes from"}}
	for _, m := range c.Mounts {
		places.Rows = append(places.Rows, []string{m.Target, mountSource(m)})
	}
	nets := ui.Block{Heading: "Networks", Headers: []string{"Network", "Address"}}
	if c.HostNet {
		nets.Rows = append(nets.Rows, []string{"that of this computer", "-"})
	}
	for _, n := range c.Networks {
		nets.Rows = append(nets.Rows, []string{n.Network, orDash(n.Address)})
	}
	health := ui.Block{Heading: "Last health checks", Headers: []string{"Time", "Result", "Answer"}}
	for _, p := range c.Probes {
		health.Rows = append(health.Rows, []string{p.Time, map[bool]string{true: "good", false: fmt.Sprintf("failed (%d)", p.Code)}[p.Code == 0], orDash(p.Output)})
	}
	env := ui.Block{Heading: "Variables (values are not shown)"}
	for _, n := range c.Env {
		env.Add("-", "%s", n)
	}
	procs := ui.Block{Heading: "Programs", Headers: d.Titles, Rows: d.Processes}
	if len(d.Notes) > 0 {
		b.Notes = d.Notes
	}
	return ui.Document{Title: "Container " + c.Name, Blocks: nonEmpty(b, risk, u, ports, places, nets, health, env, procs)}
}

// containerLogs shows messages, or follows them as they come.
func (a *App) containerLogs(title string, ids []string) {
	n, ok := a.UI.Menu(title, "", []ui.Item{{Label: "The last messages"}, {Label: "Filter", Detail: "by time, text or errors"}, {Label: "Follow", Detail: "shows new messages as they come"}}, "Back")
	if !ok {
		return
	}
	p := docker.LogParams{IDs: ids, Lines: 200}
	if n == 1 {
		f, ok := a.UI.Form(title, "", []ui.Field{
			{Label: "Lines", Value: "1000", Help: fmt.Sprintf("at most, for each container; up to %d", docker.MaxLogLines), Check: validation.IntRange(1, docker.MaxLogLines)},
			{Label: "Since", Value: "", Help: "minutes ago. Empty for all", Check: optional(validation.IntRange(1, 5256000))},
			{Label: "Contains", Value: ""},
			{Label: "Only errors", Value: "no", Options: []string{"no", "yes"}, Help: "what programs wrote to their error output"}})
		if !ok {
			return
		}
		p.Lines, _ = strconv.Atoi(f[0])
		p.Since, _ = strconv.Atoi(f[1])
		p.Text, p.Errors = f[2], f[3] == "yes"
	}
	if n == 2 {
		p.Lines = 20
		a.followLogs(p)
		return
	}
	l, ok := query[docker.Log](a, docker.LogsID, p)
	if !ok {
		return
	}
	b := ui.Block{Headers: []string{"Time", "Message"}, Notes: l.Notes}
	if len(ids) > 1 {
		b.Headers = []string{"Time", "Container", "Message"}
	}
	for _, x := range l.Lines {
		if x.Error {
			x.Text = "! " + x.Text
		}
		r := []string{x.Time.Local().Format("2006-01-02 15:04:05"), x.Text}
		if len(ids) > 1 {
			r = slices.Insert(r, 1, x.Container)
		}
		b.Rows = append(b.Rows, r)
	}
	b.Notes = append(b.Notes, fmt.Sprintf("%d messages. ! marks the error output", len(l.Lines)))
	a.UI.Show(ui.Document{Title: title, Blocks: []ui.Block{b}})
}

func (a *App) followLogs(p docker.LogParams) {
	b, err := json.Marshal(p)
	if err != nil {
		a.message("Internal error", err.Error())
		return
	}
	a.UI.Suspend(func() { fmt.Fprintln(os.Stderr, "New messages appear here as they come. Ctrl-C ends this.") })
	r, err := a.call(permissions.Request{Action: permissions.ActionExecute, Operation: docker.FollowID, Params: b, Follow: true})
	switch {
	case err != nil:
		a.message("Not available", err.Error())
	case r.Outcome.Error != "":
		a.message("Not available", r.Outcome.Error)
	}
}

// --- a new container

// parsePorts reads "8080:80, 5353:53/udp".
func parsePorts(s, address string) (out []docker.Port, err error) {
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		spec, proto, ok := strings.Cut(x, "/")
		if !ok {
			proto = "tcp"
		}
		host, in, ok := strings.Cut(spec, ":")
		if !ok {
			in = host
		}
		h, err1 := strconv.Atoi(host)
		c, err2 := strconv.Atoi(in)
		if err1 != nil || err2 != nil || h < 1 || c < 1 || h > 65535 || c > 65535 || proto != "tcp" && proto != "udp" {
			return nil, errors.New("write for example 8080:80 or 5353:53/udp: first the port of this computer, then that of the container")
		}
		out = append(out, docker.Port{Proto: proto, Container: c, Address: address, Host: h})
	}
	return out, nil
}

// parsePlaces reads "data:/var/lib/data, /srv/web:/web:ro".
func parsePlaces(s string) (out []docker.Place, err error) {
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x == "" {
			continue
		}
		f := strings.Split(x, ":")
		p := docker.Place{}
		if len(f) == 3 && f[2] == "ro" {
			p.ReadOnly, f = true, f[:2]
		}
		if len(f) != 2 {
			return nil, errors.New("write for example data:/var/lib/data or /srv/web:/web:ro")
		}
		if p.Target = f[1]; path.IsAbs(f[0]) {
			p.Source = f[0]
		} else if p.Volume = f[0]; docker.ValidName(f[0]) != nil {
			return nil, fmt.Errorf("%q is neither a full path nor the name of a volume", f[0])
		}
		if err := docker.ValidTarget(p.Target); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// splitCommand splits a command. Quotes keep words together; nothing else is special,
// because no shell reads it.
func splitCommand(s string) (out []string, err error) {
	var w strings.Builder
	var quote rune
	open := false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			w.WriteRune(r)
		case r == '"' || r == '\'':
			quote, open = r, true
		case r == ' ':
			if open {
				out = append(out, w.String())
			}
			w.Reset()
			open = false
		default:
			w.WriteRune(r)
			open = true
		}
	}
	if quote != 0 {
		return nil, errors.New("a quote is not closed")
	}
	if open {
		out = append(out, w.String())
	}
	return out, nil
}

const (
	onlyHere  = "only this computer"
	everybody = "everybody"
)

func (a *App) newContainer(image string) {
	v, ok := a.dockerView(false)
	if !ok {
		return
	}
	if image == "" {
		var m menuItems
		for _, i := range v.Images {
			for _, n := range i.Names {
				m.add(n, ui.Bytes(uint64(max(0, i.Size))), func() { image = n })
			}
		}
		m.add("Download another one", "", func() { image = a.pullImage("") })
		if !a.choose("Create a container", "From which image?", m) || image == "" {
			return
		}
	}
	d, ok := query[docker.ImageDetails](a, docker.ImageID, docker.ImageParams{Name: image})
	if !ok {
		return
	}
	nets := []string{"bridge"}
	for _, n := range v.Networks {
		if n.Driver == "bridge" && !n.Builtin() {
			nets = append(nets, n.Name)
		}
	}
	hints := "Nothing happens before you have seen the plan."
	if len(d.Ports) > 0 {
		hints += " The image offers the ports " + strings.Join(d.Ports, ", ") + "."
	}
	if len(d.Volumes) > 0 {
		hints += " It keeps data in " + strings.Join(d.Volumes, " and ") + "; give it a volume there."
	}
	base := path.Base(image)
	base, _, _ = strings.Cut(base, "@")
	base, _, _ = strings.Cut(base, ":")
	fields := []ui.Field{
		{Label: "Name", Value: base, Check: docker.ValidName},
		{Label: "Ports", Help: "port of this computer:port of the container, such as 8080:80, 5353:53/udp", Check: func(s string) error { _, err := parsePorts(s, ""); return err }},
		{Label: "Who may use the ports", Value: onlyHere, Options: []string{onlyHere, everybody}, Help: "everybody includes those whom UFW or firewalld would refuse"},
		{Label: "Volumes and directories", Help: "name or directory:place in the container, such as data:/data, /srv/web:/web:ro", Check: func(s string) error { _, err := parsePlaces(s); return err }},
		{Label: "Variables", Help: "only the names, separated by spaces. DAST asks for the values next", Check: func(s string) error {
			for _, n := range strings.Fields(s) {
				if err := docker.ValidVariable(n); err != nil {
					return err
				}
			}
			return nil
		}},
		{Label: "Network", Value: "bridge", Options: append(nets, "none"), Help: "bridge is the usual one"},
		policyField("no"),
	}
	fields = append(fields, limitFields("", "")...)
	fields = append(fields,
		ui.Field{Label: "User", Value: "", Help: "name or number in the container. Empty for " + map[bool]string{true: "root, as the image wants", false: d.User}[d.User == ""], Check: docker.ValidUser},
		ui.Field{Label: "Protect its files", Value: "no", Options: []string{"no", "yes"}, Help: "its programs can then write only to volumes and /tmp. Not every image works that way"},
		ui.Field{Label: "Command", Value: "", Help: "instead of the one of the image: " + orDash(d.Command), Check: func(s string) error { _, err := splitCommand(s); return err }},
		ui.Field{Label: "Start it", Value: "yes", Options: []string{"yes", "no"}})
	f, ok := a.UI.Form("New container from "+image, hints, fields)
	if !ok {
		return
	}
	address := "127.0.0.1"
	if f[2] == everybody {
		address = ""
	}
	// The form has checked all of these.
	p := docker.CreateParams{Image: image, Name: f[0], Network: f[5], Restart: f[6], Memory: megabytes(f[7]), CPUs: processors(f[8]), User: f[9], ReadOnly: f[10] == "yes", Start: f[12] == "yes"}
	p.Ports, _ = parsePorts(f[1], address)
	p.Places, _ = parsePlaces(f[3])
	p.Command, _ = splitCommand(f[11])
	if names := strings.Fields(f[4]); len(names) > 0 {
		var ask []ui.Field
		for _, n := range names {
			ask = append(ask, ui.Field{Label: n, Secret: true})
		}
		values, ok := a.UI.Form("Values of the variables", "They are not shown, and DAST does not record them.", ask)
		if !ok {
			return
		}
		for i, n := range names {
			p.Env = append(p.Env, docker.Variable{Name: n, Value: values[i]})
		}
	}
	a.change(docker.CreateID, "Create", p)
}
