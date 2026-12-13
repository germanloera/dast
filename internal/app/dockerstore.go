package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/ui"
)

// --- images

func usedBy(l []string) string {
	if len(l) == 0 {
		return "not used"
	}
	return "used by " + shortList(l)
}

func (a *App) images() {
	for {
		v, ok := a.dockerView(false)
		if !ok {
			return
		}
		var m menuItems
		nameless := []docker.Image{}
		for _, i := range v.Images {
			if len(i.Names) == 0 && len(i.UsedBy) == 0 {
				nameless = append(nameless, i)
			}
			m.add(i.Title(), fmt.Sprintf("%s, %s", ui.Bytes(uint64(max(0, i.Size))), usedBy(i.UsedBy)), func() { a.image(i) })
		}
		m.add("Download an image", "", func() { a.pullImage("") })
		if len(nameless) > 0 {
			m.add("Remove images without a name", fmt.Sprintf("%d that nothing uses", len(nameless)), func() { a.nameless(nameless) })
		}
		if !a.choose("Images", "An image is the template for containers.", m) {
			return
		}
	}
}

// pullImage downloads an image and returns its name.
func (a *App) pullImage(name string) string {
	if name == "" {
		f, ok := a.UI.Form("Download an image", "Without a registry the name leads to Docker Hub. DAST shows the complete name before it starts.", []ui.Field{
			{Label: "Image", Help: "such as debian:trixie or registry.example.com/shop/web:2.1", Check: docker.ValidImage}})
		if !ok {
			return ""
		}
		name = f[0]
	}
	o, ok := a.change(docker.PullID, "Download", docker.ImageParams{Name: name})
	if !ok {
		return ""
	}
	var d docker.ImageDetails
	if json.Unmarshal(o.Data, &d) == nil {
		var b ui.Block
		full, _ := docker.FullName(name) // it was accepted before
		b.Add("Image", "%s", full)
		b.Add("ID", "%s", d.ID)
		for _, x := range d.Digests {
			b.Add("Digest", "%s", x)
		}
		b.Add("Made", "%s", orDash(d.Created))
		b.Add("Runs as", "%s", map[bool]string{true: "root", false: d.User}[d.User == ""])
		b.Notes = []string{"the digest names exactly this image. Used instead of the tag, it can never mean another one"}
		a.UI.Show(ui.Document{Title: "Downloaded", Blocks: []ui.Block{b}})
	}
	return name
}

func (a *App) image(i docker.Image) {
	var m menuItems
	m.add("Details", "", func() {
		ref := i.ID
		if d, ok := query[docker.ImageDetails](a, docker.ImageID, docker.ImageParams{Name: ref}); ok {
			var b ui.Block
			b.Add("Names", "%s", orNone(i.Names))
			b.Add("ID", "%s", d.ID)
			for _, x := range d.Digests {
				b.Add("Digest", "%s", x)
			}
			b.Add("Made", "%s", orDash(d.Created))
			b.Add("Size", "%s", ui.Bytes(uint64(max(0, i.Size))))
			b.Add("Containers", "%s", orNone(i.UsedBy))
			b.Add("Runs as", "%s", map[bool]string{true: "root", false: d.User}[d.User == ""])
			b.Add("Command", "%s", orDash(d.Command))
			b.Add("Ports", "%s", orNone(d.Ports))
			b.Add("Keeps data in", "%s", orNone(d.Volumes))
			b.Add("Variables", "%s", orNone(d.Env))
			b.Add("Health check", "%s", yesNo(d.Health))
			a.UI.Show(ui.Document{Title: "Image " + i.Title(), Blocks: []ui.Block{b}})
		}
	})
	if len(i.Names) > 0 {
		m.add("Create a container from it", "", func() { a.newContainer(i.Names[0]) })
		m.add("Download again", "to get a newer one", func() { a.pullImage(i.Names[0]) })
	}
	for _, n := range i.Names {
		label := "Remove"
		if len(i.Names) > 1 {
			label = "Remove the name " + n
		}
		m.add(label, "", func() { a.change(docker.ImagesID, "Remove", docker.ImagesParams{Refs: []string{n}}) })
	}
	if len(i.Names) == 0 {
		m.add("Remove", "", func() { a.change(docker.ImagesID, "Remove", docker.ImagesParams{Refs: []string{i.ID}}) })
	}
	a.choose("Image "+i.Title(), capital(usedBy(i.UsedBy))+".", m)
}

func (a *App) nameless(l []docker.Image) {
	items, on := make([]ui.Item, len(l)), make([]bool, len(l))
	for i, x := range l {
		items[i] = ui.Item{Label: x.Title(), Detail: fmt.Sprintf("%s, made %s", ui.Bytes(uint64(max(0, x.Size))), time.Unix(x.Created, 0).Format("2006-01-02"))}
	}
	on, ok := a.UI.Checklist("Images without a name", "Usually these are old versions that lost their name to a newer one. Choose which to remove.", items, on)
	if !ok {
		return
	}
	var p docker.ImagesParams
	for i, x := range l {
		if on[i] {
			p.Refs = append(p.Refs, x.ID)
		}
	}
	if len(p.Refs) > 0 {
		a.change(docker.ImagesID, "Remove", p)
	}
}

// --- volumes

func (a *App) volumes() {
	sizes := false
	for {
		v, ok := a.dockerView(sizes)
		if !ok {
			return
		}
		var m menuItems
		for _, x := range v.Volumes {
			name, detail := x.Name, usedBy(x.UsedBy)
			if x.Anonymous {
				name = name[:min(12, len(name))] + " (without a name)"
			}
			if x.Size >= 0 {
				detail = ui.Bytes(uint64(x.Size)) + ", " + detail
			}
			m.add(name, detail, func() { a.dockerVolume(x) })
		}
		m.add("Create a volume", "", func() {
			if f, ok := a.UI.Form("Create a volume", "A volume keeps data when its container is removed.", []ui.Field{{Label: "Name", Check: docker.ValidName}}); ok {
				a.change(docker.VolumeID, "Create", docker.VolumeParams{Action: docker.Create, Name: f[0]})
			}
		})
		if !sizes && len(v.Volumes) > 0 {
			m.add("Measure the sizes", "can take a while", func() { sizes = true })
		}
		if !a.choose("Volumes", strings.Join(append([]string{"Volumes hold the data of containers."}, v.Notes...), " "), m) {
			return
		}
	}
}

func (a *App) dockerVolume(v docker.Volume) {
	var b ui.Block
	b.Add("Name", "%s", v.Name)
	b.Add("Created", "%s", v.Created)
	b.Add("Used by", "%s", orNone(v.UsedBy))
	b.Add("Compose project", "%s", orDash(v.Project))
	b.Add("Driver", "%s", v.Driver)
	if v.Device() != "" {
		b.Add("Stands for", "%s", v.Device())
	}
	if v.Size >= 0 {
		b.Add("Size", "%s", ui.Bytes(uint64(v.Size)))
	}
	var m menuItems
	m.add("Details", "", func() { a.UI.Show(ui.Document{Title: "Volume", Blocks: []ui.Block{b}}) })
	if len(v.UsedBy) == 0 {
		m.add("Delete", "with all data in it", func() {
			a.change(docker.VolumeID, "Delete", docker.VolumeParams{Action: docker.Remove, Name: v.Name})
		})
	}
	a.choose("Volume "+v.Name[:min(40, len(v.Name))], capital(usedBy(v.UsedBy))+".", m)
}

// --- networks

func (a *App) dockerNetworks() {
	for {
		v, ok := a.dockerView(false)
		if !ok {
			return
		}
		var m menuItems
		for _, n := range v.Networks {
			m.add(n.Name, strings.TrimSpace(strings.Join(n.Subnets, ", ")+"  "+usedBy(n.UsedBy)), func() { a.dockerNetwork(n) })
		}
		m.add("Create a network", "", a.newNetwork)
		if !a.choose("Networks of Docker", "Containers in the same network find each other by name.", m) {
			return
		}
	}
}

func (a *App) newNetwork() {
	s, ok := query[docker.Suggestion](a, docker.FreeID, struct{}{})
	if !ok {
		return
	}
	f, ok := a.UI.Form("Create a network", "The suggested addresses are not used by anything that DAST found on this computer.", []ui.Field{
		{Label: "Name", Check: docker.ValidName},
		{Label: "Addresses", Value: s.Subnet, Help: "a private range such as 172.20.0.0/24", Check: docker.ValidSubnet},
		{Label: "Way to the outside", Value: "yes", Options: []string{"yes", "no"}, Help: "no: the containers reach only each other"}})
	if ok {
		a.change(docker.NetworkID, "Create", docker.NetworkParams{Action: docker.Create, Name: f[0], Subnet: f[1], Internal: f[2] == "no"})
	}
}

func (a *App) dockerNetwork(n docker.Network) {
	var b ui.Block
	b.Add("Name", "%s", n.Name)
	b.Add("Kind", "%s", n.Driver)
	b.Add("Addresses", "%s", orNone(n.Subnets))
	b.Add("Gateway", "%s", orDash(n.Gateway))
	b.Add("Way to the outside", "%s", yesNo(!n.Internal))
	b.Add("Link in this computer", "%s", orDash(n.Link))
	b.Add("Containers", "%s", orNone(n.UsedBy))
	b.Add("Compose project", "%s", orDash(n.Project))
	var m menuItems
	m.add("Details", "", func() { a.UI.Show(ui.Document{Title: "Network " + n.Name, Blocks: []ui.Block{b}}) })
	if !n.Builtin() && len(n.UsedBy) == 0 {
		m.add("Remove", "", func() { a.change(docker.NetworkID, "Remove", docker.NetworkParams{Action: docker.Remove, ID: n.ID}) })
	}
	a.choose("Network "+n.Name, capital(usedBy(n.UsedBy))+".", m)
}

// connections changes the networks of a container.
func (a *App) connections(id string) {
	v, ok := a.dockerView(false)
	if !ok {
		return
	}
	c, ok := v.Find(id)
	if !ok {
		return
	}
	var m menuItems
	for _, n := range v.Networks {
		if n.Name == "host" || n.Name == "none" {
			continue
		}
		p := docker.ConnectParams{Container: id, Network: n.ID}
		label := "Connect with " + n.Name
		for _, x := range n.UsedBy {
			if x == c.Name {
				p.Disconnect, label = true, "Disconnect from "+n.Name
			}
		}
		m.add(label, strings.Join(n.Subnets, ", "), func() { a.change(docker.ConnectID, strings.Fields(label)[0], p) })
	}
	a.choose("Networks of "+c.Name, "Now: "+networksOf(c)+".", m)
}
