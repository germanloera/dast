package virt

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// node is an element of a definition. DAST changes only single elements of a
// definition, so everything it does not know has to survive: names keep their
// prefix, and comments stay. The standard decoder would lose both.
type node struct {
	name string // with its prefix, such as "qemu:commandline"
	attr []attribute
	kids []*node
	text string // of an element without name: text or, with comment, a comment
	note bool
}

type attribute struct{ name, value string }

func full(n xml.Name) string {
	if n.Space == "" {
		return n.Local
	}
	return n.Space + ":" + n.Local
}

// maxDepth keeps a hostile file from using up the stack.
const maxDepth = 100

func parseXML(s string) (*node, error) {
	d := xml.NewDecoder(strings.NewReader(s))
	top := &node{}
	open := []*node{top}
	for {
		t, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the definition cannot be read: %w", err)
		}
		in := open[len(open)-1]
		switch t := t.(type) {
		case xml.StartElement:
			n := &node{name: full(t.Name)}
			for _, a := range t.Attr {
				n.attr = append(n.attr, attribute{full(a.Name), a.Value})
			}
			in.kids = append(in.kids, n)
			if open = append(open, n); len(open) > maxDepth {
				return nil, errors.New("the definition is nested too deeply")
			}
		case xml.EndElement:
			if len(open) == 1 || in.name != full(t.Name) {
				return nil, errors.New("the definition is damaged")
			}
			open = open[:len(open)-1]
		case xml.CharData:
			if len(open) > 1 {
				in.kids = append(in.kids, &node{text: string(t)})
			}
		case xml.Comment:
			if len(open) > 1 {
				in.kids = append(in.kids, &node{text: string(t), note: true})
			}
		}
	}
	if len(open) != 1 {
		return nil, errors.New("the definition is not complete")
	}
	if len(top.kids) != 1 {
		return nil, errors.New("the definition is empty or damaged")
	}
	return top.kids[0], nil
}

func escape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

var plain = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", "&#xD;")

func (n *node) write(b *strings.Builder) {
	switch {
	case n.note:
		b.WriteString("<!--" + n.text + "-->")
		return
	case n.name == "":
		b.WriteString(plain.Replace(n.text))
		return
	}
	b.WriteString("<" + n.name)
	for _, a := range n.attr {
		b.WriteString(" " + a.name + `="` + escape(a.value) + `"`)
	}
	if len(n.kids) == 0 {
		b.WriteString("/>")
		return
	}
	b.WriteString(">")
	for _, k := range n.kids {
		k.write(b)
	}
	b.WriteString("</" + n.name + ">")
}

func (n *node) String() string {
	var b strings.Builder
	n.write(&b)
	return b.String()
}

func (n *node) clone() *node {
	c := *n
	c.attr, c.kids = slices.Clone(n.attr), nil
	for _, k := range n.kids {
		c.kids = append(c.kids, k.clone())
	}
	return &c
}

// get returns the value of an attribute. Like all reading functions here it
// also works on nil, so that paths can be followed without questions.
func (n *node) get(name string) string {
	if n != nil {
		for _, a := range n.attr {
			if a.name == name {
				return a.value
			}
		}
	}
	return ""
}

func (n *node) set(name, value string) *node {
	for i := range n.attr {
		if n.attr[i].name == name {
			n.attr[i].value = value
			return n
		}
	}
	n.attr = append(n.attr, attribute{name, value})
	return n
}

func (n *node) unset(name string) {
	n.attr = slices.DeleteFunc(n.attr, func(a attribute) bool { return a.name == name })
}

// all returns the elements at a path such as "devices/disk".
func (n *node) all(path string) (out []*node) {
	if n == nil {
		return nil
	}
	first, rest, more := strings.Cut(path, "/")
	for _, k := range n.kids {
		if k.name != first {
			continue
		}
		if more {
			out = append(out, k.all(rest)...)
		} else {
			out = append(out, k)
		}
	}
	return out
}

func (n *node) at(path string) *node {
	if l := n.all(path); len(l) > 0 {
		return l[0]
	}
	return nil
}

// value is the text in an element.
func (n *node) value(path string) string {
	if path != "" {
		n = n.at(path)
	}
	if n == nil {
		return ""
	}
	s := ""
	for _, k := range n.kids {
		if k.name == "" && !k.note {
			s += k.text
		}
	}
	return strings.TrimSpace(s)
}

func (n *node) put(text string) *node {
	n.kids = []*node{{text: text}}
	return n
}

// need returns the element with a name, which is added if it is missing.
func (n *node) need(name string) *node {
	if k := n.at(name); k != nil {
		return k
	}
	return n.add(&node{name: name})
}

func (n *node) add(k *node) *node {
	n.kids = append(n.kids, k)
	return k
}

// drop removes elements of one name for which f holds, or all of them.
func (n *node) drop(name string, f func(*node) bool) (gone int) {
	if n == nil {
		return 0
	}
	n.kids = slices.DeleteFunc(n.kids, func(k *node) bool {
		hit := k.name == name && (f == nil || f(k))
		if hit {
			gone++
		}
		return hit
	})
	return gone
}

// elem makes an element. Attributes are given as pairs.
func elem(name string, pairs ...string) *node {
	n := &node{name: name}
	for i := 0; i+1 < len(pairs); i += 2 {
		n.attr = append(n.attr, attribute{pairs[i], pairs[i+1]})
	}
	return n
}

func (n *node) with(kids ...*node) *node {
	n.kids = append(n.kids, kids...)
	return n
}

// lacks returns the first part of want that is not in got, or "". Libvirt adds
// much by itself, so more than wanted is fine. The order of equal elements
// does not count.
func lacks(want, got *node) string {
	if got == nil {
		return want.name
	}
	for _, a := range want.attr {
		if v, ok := got.has(a.name); !ok || v != a.value {
			return want.name + " " + a.name
		}
	}
	if w := want.value(""); w != "" && w != got.value("") {
		return want.name
	}
	used := map[*node]bool{}
	for _, k := range want.kids {
		if k.name == "" {
			continue
		}
		why, found := k.name, false
		for _, g := range got.kids {
			if g.name != k.name || used[g] {
				continue
			}
			s := lacks(k, g)
			if s == "" {
				used[g], found = true, true
				break
			}
			why = s
		}
		if !found {
			if !strings.HasPrefix(why, k.name) {
				why = k.name + " " + why
			}
			return why
		}
	}
	return ""
}

func (n *node) has(name string) (string, bool) {
	for _, a := range n.attr {
		if a.name == name {
			return a.value, true
		}
	}
	return "", false
}

// canon is the content without the layout, for a fingerprint.
func (n *node) canon() string {
	if n == nil {
		return ""
	}
	c := n.clone()
	c.trim()
	return c.String()
}

func (n *node) trim() {
	n.kids = slices.DeleteFunc(n.kids, func(k *node) bool { return k.note || k.name == "" && strings.TrimSpace(k.text) == "" })
	slices.SortFunc(n.attr, func(a, b attribute) int { return strings.Compare(a.name, b.name) })
	for _, k := range n.kids {
		k.trim()
	}
}
