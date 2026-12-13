package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// Pool is a range from which Docker takes the ranges of new networks.
type Pool struct {
	Base string `json:"base"`
	Size int    `json:"size"`
}

// Settings is the part of daemon.json that DAST changes.
type Settings struct {
	// LogSize in MiB and LogFiles limit the log of each new container. 0
	// means no limit.
	LogSize     int      `json:"log_size,omitempty"`
	LogFiles    int      `json:"log_files,omitempty"`
	LiveRestore bool     `json:"live_restore,omitempty"`
	Pools       []Pool   `json:"pools,omitempty"`
	DNS         []string `json:"dns,omitempty"`
	// Others names the settings that DAST leaves alone.
	Others []string `json:"others,omitempty"`

	entries []entry
	logs    map[string]string
	driver  string
	hosts   []string
	tls     bool
	text    string
	exists  bool
}

// entry keeps a setting as it was written, and the order of the file.
type entry struct {
	key   string
	value json.RawMessage
}

// readSettings reads daemon.json. A missing file is an empty one.
func readSettings(f fsx.FS) (s Settings, err error) {
	b, err := f.ReadFile(configPath)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	s.text, s.exists = string(b), true
	bad := func(err error) (Settings, error) {
		return s, fmt.Errorf("%s cannot be understood, so DAST does not change it: %w", configPath, err)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return s, nil
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return bad(errors.New("it is not a list of settings"))
	}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return bad(err)
		}
		e := entry{key: t.(string)}
		if err := d.Decode(&e.value); err != nil {
			return bad(err)
		}
		if slices.ContainsFunc(s.entries, func(x entry) bool { return x.key == e.key }) {
			return bad(fmt.Errorf("the setting %q is there twice", e.key))
		}
		s.entries = append(s.entries, e)
	}
	if _, err := d.Token(); err != nil {
		return bad(err)
	}
	if d.More() {
		return bad(errors.New("there is something after the end"))
	}
	for _, e := range s.entries {
		var err error
		switch e.key {
		case "log-opts":
			if err = json.Unmarshal(e.value, &s.logs); err == nil {
				s.LogSize, s.LogFiles = logMiB(s.logs["max-size"]), 0
				s.LogFiles, _ = strconv.Atoi(s.logs["max-file"])
			}
		case "log-driver":
			err = json.Unmarshal(e.value, &s.driver)
		case "live-restore":
			err = json.Unmarshal(e.value, &s.LiveRestore)
		case "default-address-pools":
			err = json.Unmarshal(e.value, &s.Pools)
		case "dns":
			err = json.Unmarshal(e.value, &s.DNS)
		case "hosts":
			err = json.Unmarshal(e.value, &s.hosts)
			s.Others = append(s.Others, e.key)
		case "tlsverify":
			err = json.Unmarshal(e.value, &s.tls)
			s.Others = append(s.Others, e.key)
		default:
			s.Others = append(s.Others, e.key)
		}
		if err != nil {
			return bad(fmt.Errorf("%s: %w", e.key, err))
		}
	}
	return s, nil
}

// logMiB reads a size of Docker such as 10m. Less than one MiB counts as one.
func logMiB(s string) int {
	s = strings.ToLower(strings.TrimSuffix(strings.ToLower(s), "b"))
	if s == "" || s == "-1" {
		return 0
	}
	unit := map[byte]float64{'k': 1.0 / 1024, 'm': 1, 'g': 1024}[s[len(s)-1]]
	if unit == 0 {
		unit = 1.0 / (1 << 20)
	} else {
		s = s[:len(s)-1]
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return max(1, int(n*unit))
}

func (s *Settings) set(key string, v any) {
	b, _ := json.Marshal(v) // plain data cannot fail
	i := slices.IndexFunc(s.entries, func(e entry) bool { return e.key == key })
	if i < 0 {
		s.entries = append(s.entries, entry{key, b})
	} else {
		s.entries[i].value = b
	}
}

func (s *Settings) drop(key string) {
	s.entries = slices.DeleteFunc(s.entries, func(e entry) bool { return e.key == key })
}

// with returns the settings after a change, and what changes in words.
func (s Settings) with(p Settings) (out Settings, changes []operation.Change) {
	out = s
	out.entries = slices.Clone(s.entries)
	note := func(what, from, to string) {
		changes = append(changes, operation.Change{Subject: what, Action: "change", Detail: from + " -> " + to})
	}
	if p.LogSize != s.LogSize || p.LogFiles != s.LogFiles {
		logs := map[string]string{}
		for k, v := range s.logs {
			logs[k] = v
		}
		for k, v := range map[string]string{"max-size": strconv.Itoa(p.LogSize) + "m", "max-file": strconv.Itoa(p.LogFiles)} {
			if logs[k] = v; p.LogSize == 0 {
				delete(logs, k)
			}
		}
		if out.set("log-opts", logs); len(logs) == 0 {
			out.drop("log-opts")
		}
		note("logs of new containers", s.logWords(), p.logWords())
	}
	if p.LiveRestore != s.LiveRestore {
		if out.set("live-restore", true); !p.LiveRestore {
			out.drop("live-restore")
		}
		words := map[bool]string{true: "go on", false: "stop"}
		note("containers while Docker restarts", words[s.LiveRestore], words[p.LiveRestore])
	}
	if !slices.Equal(p.Pools, s.Pools) {
		if out.set("default-address-pools", p.Pools); len(p.Pools) == 0 {
			out.drop("default-address-pools")
		}
		note("addresses for new networks", PoolWords(s.Pools), PoolWords(p.Pools))
	}
	if !slices.Equal(p.DNS, s.DNS) {
		if out.set("dns", p.DNS); len(p.DNS) == 0 {
			out.drop("dns")
		}
		words := func(l []string) string {
			if len(l) == 0 {
				return "as this computer"
			}
			return strings.Join(l, ", ")
		}
		note("DNS servers of new containers", words(s.DNS), words(p.DNS))
	}
	return
}

func (s Settings) logWords() string {
	if s.LogSize == 0 {
		return "no limit"
	}
	return fmt.Sprintf("%d files of %d MiB", max(1, s.LogFiles), s.LogSize)
}

// PoolWords writes pools the way ParsePools reads them.
func PoolWords(l []Pool) string {
	if len(l) == 0 {
		return "chosen by Docker"
	}
	var out []string
	for _, p := range l {
		out = append(out, fmt.Sprintf("%s /%d", p.Base, p.Size))
	}
	return strings.Join(out, ", ")
}

// ParsePools reads "10.200.0.0/16 /24, 172.20.0.0/14 /20". Without a size,
// each network gets a /24.
func ParsePools(s string) (out []Pool, err error) {
	for _, x := range strings.Split(s, ",") {
		f := strings.Fields(x)
		if len(f) == 0 {
			continue
		}
		p := Pool{Base: f[0], Size: 24}
		if len(f) > 2 {
			return nil, errors.New("write for example 10.200.0.0/16 /24")
		}
		if len(f) == 2 {
			if p.Size, err = strconv.Atoi(strings.TrimPrefix(f[1], "/")); err != nil {
				return nil, errors.New("write for example 10.200.0.0/16 /24")
			}
		}
		if err := p.valid(); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func (p Pool) valid() error {
	b, err := parsePool(p.Base)
	if err != nil {
		return err
	}
	if p.Size < b.Bits() || p.Size > 29 || p.Size-b.Bits() > 16 {
		return fmt.Errorf("networks of size /%d do not fit into %s", p.Size, p.Base)
	}
	return nil
}

func parsePool(s string) (netip.Prefix, error) {
	// A pool may be larger than a network.
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() && p.Addr().IsPrivate() && p == p.Masked() && p.Bits() >= 8 && p.Bits() < 12 {
		return p, nil
	}
	return parseSubnet(s)
}

// encode writes the file with the settings of others as they were.
func (s Settings) encode() []byte {
	var b bytes.Buffer
	b.WriteString("{")
	for i, e := range s.entries {
		if i > 0 {
			b.WriteString(",")
		}
		k, _ := json.Marshal(e.key)
		b.WriteString("\n")
		b.Write(k)
		b.WriteString(": ")
		b.Write(e.value)
	}
	b.WriteString("\n}\n")
	var out bytes.Buffer
	if json.Indent(&out, b.Bytes(), "", "  ") != nil {
		return b.Bytes()
	}
	return out.Bytes()
}

// validate has dockerd check a file before it is used.
func validate(ctx context.Context, env *operation.Env, data []byte) error {
	const dir = "/run/dast"
	if err := env.FS.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f := path.Join(dir, "docker-daemon.json")
	if err := env.FS.WriteAtomic(f, data, fsx.Meta{Mode: 0o600}); err != nil {
		return err
	}
	defer env.FS.Remove(f)
	if _, err := env.Run.Run(ctx, execx.Cmd{Name: "dockerd", Args: []string{"--validate", "--config-file", f}}); err != nil {
		return fmt.Errorf("Docker does not accept the new settings: %w", err)
	}
	return nil
}
