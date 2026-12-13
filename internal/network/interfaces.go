package network

import (
	"path"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/fsx"
)

// InterfacesFile is where ifupdown starts to read.
const InterfacesFile = "/etc/network/interfaces"

// stanza is one block of an interfaces file.
type stanza struct {
	file     string
	kind     string // iface, auto, allow-hotplug, source, mapping, ...
	name     string // of an iface
	family   string // inet, inet6
	method   string // static, dhcp, manual, auto, loopback
	words    []string
	options  [][2]string
	from, to int // lines, to is exclusive
}

func (s stanza) option(names ...string) string {
	for _, o := range s.options {
		if slices.Contains(names, o[0]) {
			return o[1]
		}
	}
	return ""
}

// interfaces is the configuration of ifupdown.
type interfaces struct {
	stanzas []stanza
	files   map[string]string
	order   []string
}

func isStart(w string) bool {
	switch w {
	case "iface", "auto", "mapping", "source", "source-directory", "template", "rename", "no-auto-down", "no-scripts":
		return true
	}
	return strings.HasPrefix(w, "allow-")
}

// readInterfaces reads the files as ifupdown does, following source lines.
func readInterfaces(f fsx.FS) interfaces {
	n := interfaces{files: map[string]string{}}
	n.read(f, InterfacesFile, 0)
	return n
}

func (n *interfaces) read(f fsx.FS, p string, depth int) {
	if _, seen := n.files[p]; seen || depth > 8 {
		return
	}
	b, err := f.ReadFile(p)
	if err != nil {
		return
	}
	n.files[p], n.order = string(b), append(n.order, p)
	for _, s := range parseInterfaces(p, string(b)) {
		n.stanzas = append(n.stanzas, s)
		for _, w := range s.words[1:] {
			if !path.IsAbs(w) {
				w = path.Join(path.Dir(p), w)
			}
			switch s.kind {
			case "source":
				for _, q := range f.Glob(w) {
					if st, err := f.Stat(q); err == nil && !st.IsDir() {
						n.read(f, q, depth+1)
					}
				}
			case "source-directory":
				for _, q := range f.Glob(w + "/*") {
					// The same names as run-parts accepts.
					if strings.Trim(strings.ToLower(path.Base(q)), "abcdefghijklmnopqrstuvwxyz0123456789_-") == "" {
						n.read(f, q, depth+1)
					}
				}
			}
		}
	}
}

func parseInterfaces(file, text string) (out []stanza) {
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); {
		from, l := i, lines[i]
		for i++; strings.HasSuffix(l, "\\") && i < len(lines); i++ {
			l = strings.TrimSuffix(l, "\\") + " " + lines[i]
		}
		w := strings.Fields(l)
		if len(w) == 0 || strings.HasPrefix(w[0], "#") {
			continue
		}
		if !isStart(w[0]) {
			if len(out) > 0 && (out[len(out)-1].kind == "iface" || out[len(out)-1].kind == "mapping") {
				s := &out[len(out)-1]
				s.options = append(s.options, [2]string{w[0], strings.Join(w[1:], " ")})
				s.to = i
			}
			continue
		}
		s := stanza{file: file, kind: w[0], words: w, from: from, to: i}
		if w[0] == "iface" && len(w) > 1 {
			s.name = w[1]
			if len(w) > 3 && !strings.Contains(w[2], "inherits") {
				s.family, s.method = w[2], w[3]
			}
		}
		out = append(out, s)
	}
	return out
}

// without returns the files that mention name, with those blocks removed.
func (n interfaces) without(name string) map[string]string { return n.with(name, "", "") }

// with puts text in file where the blocks of name were, or at the end.
func (n interfaces) with(name, file, text string) map[string]string {
	out := map[string]string{}
	placed := text == ""
	for _, p := range n.order {
		lines := strings.Split(n.files[p], "\n")
		drop, changed := make([]bool, len(lines)), false
		for _, s := range n.stanzas {
			if s.file != p {
				continue
			}
			switch {
			case s.kind == "iface" && s.name == name:
				for i := s.from; i < s.to; i++ {
					drop[i], changed = true, true
				}
			case (s.kind == "auto" || strings.HasPrefix(s.kind, "allow-")) && slices.Contains(s.words[1:], name):
				changed = true
				rest := slices.DeleteFunc(slices.Clone(s.words[1:]), func(w string) bool { return w == name })
				lines[s.from] = s.kind + " " + strings.Join(rest, " ")
				for i := s.from; i < s.to; i++ {
					drop[i] = len(rest) == 0 || i > s.from
				}
			}
		}
		if !changed {
			continue
		}
		var keep []string
		for i, l := range lines {
			if drop[i] && !placed && p == file {
				keep, placed = append(keep, strings.TrimRight(text, "\n")), true
			}
			if !drop[i] {
				keep = append(keep, l)
			}
		}
		out[p] = strings.Join(keep, "\n")
	}
	if !placed {
		t, ok := out[file]
		if !ok {
			t = n.files[file]
		}
		if t = strings.TrimRight(t, "\n"); t != "" {
			t += "\n\n"
		}
		out[file] = t + text
	}
	return out
}
