package app

import (
	"fmt"
	"path"
	"strings"

	"github.com/germanloera/dast/internal/docker"
	"github.com/germanloera/dast/internal/ui"
	"github.com/germanloera/dast/internal/validation"
)

func (a *App) projects() {
	for {
		v, ok := a.dockerView(false)
		if !ok {
			return
		}
		var m menuItems
		for _, p := range v.Projects {
			m.add(p.Name, fmt.Sprintf("%d of %d containers running", p.Running, len(p.Containers)), func() { a.project(p.Name) })
		}
		m.add("Start a project from a file", "", func() {
			f, ok := a.UI.Form("Compose file", "DAST shows what the file asks for before anything starts.", []ui.Field{
				{Label: "File", Value: path.Join(a.Home, "compose.yaml"), Help: "the full path, such as /srv/web/compose.yaml", Check: validation.AbsPath}})
			if ok {
				a.composeFile([]string{path.Clean(f[0])})
			}
		})
		if !a.choose("Compose projects", "A project is a group of containers that one file describes.", m) {
			return
		}
	}
}

func (a *App) project(name string) {
	for {
		v, ok := a.dockerView(false)
		if !ok {
			return
		}
		var p *docker.Project
		for i := range v.Projects {
			if v.Projects[i].Name == name {
				p = &v.Projects[i]
			}
		}
		if p == nil {
			return
		}
		var m menuItems
		var ids []string
		for _, c := range v.Containers {
			if c.Project == name {
				ids = append(ids, c.ID)
				m.add(c.Name, containerState(c), func() { a.container(c.ID) })
			}
		}
		do := func(label, detail, action string) {
			m.add(label, detail, func() { a.change(docker.ComposeID, label, docker.ComposeParams{Action: action, Project: name}) })
		}
		m.add("Messages of all", "", func() { a.containerLogs("Messages of "+name, ids[:min(50, len(ids))]) })
		if len(p.Files) > 0 {
			m.add("Check the files and update", strings.Join(p.Files, ", "), func() { a.composeFile(p.Files) })
		}
		if p.Running < len(p.Containers) {
			do("Start", "", docker.Start)
		}
		if p.Running > 0 {
			do("Stop", "", docker.Stop)
			do("Restart", "", docker.Restart)
		}
		do("Remove the containers", "volumes stay", docker.Down)
		if !a.choose("Project "+name, fmt.Sprintf("%d of %d containers run.", p.Running, len(p.Containers)), m) {
			return
		}
	}
}

// composeFile checks files and starts or updates their project.
func (a *App) composeFile(files []string) {
	for {
		s, ok := query[docker.Stack](a, docker.CheckFileID, docker.FileParams{Files: files})
		if !ok {
			return
		}
		a.UI.Show(stackDocument(s))
		if s.Trouble != "" {
			return
		}
		missing := s.Missing()
		var m menuItems
		if len(missing) > 0 {
			m.add("Download the missing images", strings.Join(missing, ", "), func() {
				for _, n := range missing {
					if a.pullImage(n) == "" {
						return
					}
				}
			})
		} else {
			m.add("Start or update", "shows the plan first", func() {
				a.change(docker.ComposeID, "Start", docker.ComposeParams{Action: docker.Up, Project: s.Project, Files: s.Files})
			})
			m.add("Download newer images", "then start or update", func() {
				for _, x := range s.Services {
					if !x.Build && a.pullImage(x.Image) == "" {
						return
					}
				}
			})
		}
		m.add("Show again", "", func() {})
		if !a.choose("Project "+s.Project, strings.Join(s.Files, ", "), m) {
			return
		}
	}
}

func stackDocument(s docker.Stack) ui.Document {
	var b ui.Block
	b.Add("Files", "%s", strings.Join(s.Files, ", "))
	if s.Trouble != "" {
		b.Add("Compose says", "%s", s.Trouble)
		return ui.Document{Title: "Compose does not accept the files", Blocks: []ui.Block{b}}
	}
	b.Add("Project", "%s", s.Project)
	b.Add("Networks", "%s", orNone(s.Networks))
	b.Add("Volumes", "%s", orNone(s.Volumes))
	if len(s.Profiles) > 0 {
		b.Add("Left out", "services of these profiles may not be shown and do not start: %s", strings.Join(s.Profiles, ", "))
	}
	for _, n := range s.Notes {
		b.Add("Compose says", "%s", n)
	}
	blocks := []ui.Block{b}
	risk := ui.Block{Heading: "Careful"}
	for _, x := range s.Services {
		for _, p := range x.Points {
			risk.Add("!", "%s: %s", x.Name, p.Text)
		}
	}
	blocks = append(blocks, risk)
	for _, x := range s.Services {
		d := ui.Block{Heading: "Service " + x.Name}
		state := "is here"
		if !x.Has && x.Build {
			state = "must be built first, which DAST does not do"
		} else if !x.Has {
			state = "has to be downloaded"
		}
		d.Add("Image", "%s (%s)", x.Image, state)
		d.Add("Start by itself", "%s", docker.RestartWords(x.Restart))
		for _, p := range x.Ports {
			d.Add("Opens", "%s", p)
		}
		for _, p := range x.Places {
			d.Add("Gets", "%s", p)
		}
		if len(x.Env) > 0 {
			d.Add("Variables", "%s", strings.Join(x.Env, ", "))
		}
		blocks = append(blocks, d)
	}
	return ui.Document{Title: "What the files ask for", Blocks: nonEmpty(blocks...)}
}
