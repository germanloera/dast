package sources

import (
	"slices"
	"testing"
)

const list = `# My sources
deb [arch=amd64 signed-by=/k.gpg] https://example.org/debian trixie main contrib # keep me
# deb http://old.example.org/debian trixie main
# deb is the word for a package
#deb-src http://example.org/debian trixie main

deb [trusted=yes] file:/srv/repo ./
`

const deb822 = `# header comment

Types: deb deb-src
URIs: https://example.org/debian
Suites: trixie trixie-updates
Components: main
# inner comment
X-Unknown: stays
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 abc
 -----END PGP PUBLIC KEY BLOCK-----

Types: deb
Enabled: no
URIs: https://example.org/extra
Suites: stable
Components: main
Signed-By: /k.gpg
`

func TestRoundTrip(t *testing.T) {
	for p, s := range map[string]string{"a.list": list, "a.sources": deb822, "b.list": "", "b.sources": "Types: deb\n"} {
		if got := Parse(p, s).String(); got != s {
			t.Errorf("%s changed:\n%s", p, got)
		}
	}
}

func TestParse(t *testing.T) {
	e := Parse("a.list", list).Entries
	if len(e) != 4 || !e[0].Enabled || e[0].SignedBy != "/k.gpg" || !slices.Equal(e[0].Components, []string{"main", "contrib"}) ||
		e[1].Enabled || e[2].Types[0] != "deb-src" || !e[3].Trusted || e[3].Suites[0] != "./" {
		t.Errorf("%+v", e)
	}
	e = Parse("a.sources", deb822).Entries
	if len(e) != 2 || !e[0].Enabled || e[1].Enabled || len(e[0].Suites) != 2 || e[0].SignedBy != "key inside the file" || e[1].SignedBy != "/k.gpg" {
		t.Errorf("%+v", e)
	}
}

func TestToggleIsReversible(t *testing.T) {
	for p, s := range map[string]string{"a.list": list, "a.sources": deb822} {
		n := len(Parse(p, s).Entries)
		for i := range n {
			f := Parse(p, s)
			on := f.Entries[i].Enabled
			if err := f.SetEnabled(i, !on); err != nil || f.Entries[i].Enabled == on || len(f.Entries) != n {
				t.Fatalf("%s %d: %v %+v", p, i, err, f.Entries)
			}
			f.SetEnabled(i, on)
			if f.Entries[i].Enabled != on || len(f.Entries) != n {
				t.Fatalf("%s %d: not switched back", p, i)
			}
		}
	}
}

func TestUpdateKeepsTheRest(t *testing.T) {
	f := Parse("a.list", list)
	n := f.Entries[0]
	n.URIs, n.Components = []string{"https://mirror.example.org/debian"}, []string{"main"}
	if err := f.Update(0, n); err != nil {
		t.Fatal(err)
	}
	if f.lines[1] != "deb [arch=amd64 signed-by=/k.gpg] https://mirror.example.org/debian trixie main # keep me" {
		t.Error(f.lines[1])
	}
	f = Parse("a.sources", deb822)
	n = f.Entries[0]
	n.Suites = []string{"forky"}
	if err := f.Update(0, n); err != nil {
		t.Fatal(err)
	}
	want := slices.Clone(Parse("a.sources", deb822).lines)
	want[4] = "Suites: forky"
	if !slices.Equal(f.lines, want) {
		t.Errorf("%q", f.lines)
	}
}

func TestRemoveAndIsolate(t *testing.T) {
	f := Parse("a.sources", deb822)
	one, err := f.Isolated(1)
	if err != nil || len(Parse("x.sources", one).Entries) != 1 || !Parse("x.sources", one).Entries[0].Enabled {
		t.Fatal(one, err)
	}
	if err := f.Remove(0); err != nil || len(f.Entries) != 1 || f.Entries[0].Suites[0] != "stable" || f.lines[0] != "# header comment" {
		t.Fatalf("%v %q", err, f.lines)
	}
	if f.Remove(5) == nil || f.SetEnabled(-1, true) == nil {
		t.Fatal("accepted a bad index")
	}
}

func TestValidate(t *testing.T) {
	ok := Entry{Types: []string{"deb"}, URIs: []string{"https://example.org/debian"}, Suites: []string{"trixie"}, Components: []string{"main"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := Parse("a.sources", Format(ok)).Entries; len(got) != 1 || got[0].Validate() != nil {
		t.Fatalf("%+v", got)
	}
	for name, f := range map[string]func(*Entry){
		"newline in address":   func(e *Entry) { e.URIs = []string{"https://a/\nTrusted: yes"} },
		"option in suite":      func(e *Entry) { e.Suites = []string{"[trusted=yes]"} },
		"newline in suite":     func(e *Entry) { e.Suites = []string{"a\nTrusted: yes"} },
		"newline in component": func(e *Entry) { e.Components = []string{"main\nTrusted:"} },
		"newline in key":       func(e *Entry) { e.SignedBy = "/a\nTrusted: yes" },
		"relative key":         func(e *Entry) { e.SignedBy = "a.gpg" },
		"password":             func(e *Entry) { e.URIs = []string{"https://u:p@example.org/"} },
		"scheme":               func(e *Entry) { e.URIs = []string{"ftp://example.org/"} },
		"no component":         func(e *Entry) { e.Components = nil },
		"type":                 func(e *Entry) { e.Types = []string{"rpm"} },
	} {
		e := ok
		f(&e)
		if e.Validate() == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

// The Debian installer leaves this entry behind.
func TestInstallerDisc(t *testing.T) {
	const l = "#deb cdrom:[Debian GNU/Linux 13.4.0 _Trixie_ - Official amd64 NETINST]/ trixie contrib main\n"
	f := Parse("a.list", l)
	if len(f.Entries) != 1 || f.Entries[0].URIs[0] != "cdrom:[Debian GNU/Linux 13.4.0 _Trixie_ - Official amd64 NETINST]/" ||
		!slices.Equal(f.Entries[0].Suites, []string{"trixie"}) || len(f.Entries[0].Components) != 2 || f.Entries[0].Enabled {
		t.Errorf("%+v", f.Entries)
	}
}
