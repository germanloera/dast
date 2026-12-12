//go:build vmtest

package vm

import (
	"encoding/json"
	"strings"
	"testing"

	data "github.com/germanloera/dast/data/patterns"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/patterns"
)

func softwarePatterns(t *testing.T, m *machine) {
	m.sh("root", makeRepo) // for current package lists
	files, _ := data.FS.ReadDir(".")
	n := 0
	for _, f := range files {
		b, _ := data.FS.ReadFile(f.Name())
		var d patterns.Definition
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		// Everything optional that this system offers.
		var opt []string
		for _, e := range d.Optional {
			if e.Foreign != "" {
				continue // no other architecture is enabled
			}
			for _, a := range e.Any {
				if out := m.sh("root", "apt-cache policy "+a); strings.Contains(out, "Candidate: ") && !strings.Contains(out, "Candidate: (none)") {
					opt = append(opt, a)
					break
				}
			}
		}
		_, r := m.plan(patterns.InstallID, patterns.Params{ID: d.ID, Packages: opt})
		if r.Error != "" || r.Plan == nil {
			t.Errorf("%s with %v: %s", d.ID, opt, r.Error)
			continue
		}
		n++
		t.Logf("%s: %d of %d optional, %s", d.ID, len(opt), len(d.Optional), r.Plan.Summary)
	}
	if n != 16 {
		t.Errorf("%d patterns", n)
	}

	m.want(patterns.InstallID, patterns.Params{ID: "sysadmin", Packages: []string{"ncdu"}}, operation.Done)
	m.sh("root", "command -v htop ncdu")
	// "tmux" and "rsync" are also in "server", which is complete once chrony is.
	m.want(patterns.RemoveID, patterns.Params{ID: "sysadmin", Packages: []string{"htop", "ncdu"}}, operation.Done)
	if s := m.state("htop") + m.state("ncdu"); strings.Contains(s, "ii") {
		t.Error(s)
	}
	m.want(patterns.InstallID, patterns.Params{ID: "docker"}, operation.Done)
	if out := m.sh("root", "docker info --format '{{.ServerVersion}}'; getent group docker"); !strings.Contains(out, "docker:x:") || !strings.HasSuffix(strings.TrimSpace(out), ":") {
		t.Errorf("docker does not run or its group has members: %s", out)
	}
	m.want(patterns.RemoveID, patterns.Params{ID: "docker", Packages: []string{"docker.io"}}, operation.Done)
}
