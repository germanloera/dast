// Package guard is DAST's protection against password guessing. A service of
// its own watches the log of the SSH server and blocks addresses that fail too
// often, in an nftables table that belongs to DAST alone.
package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/fsx"
)

// Paths.
const (
	PolicyPath = "/etc/dast/guard.json"
	StateDir   = "/var/lib/dast-guard"
	Socket     = "/run/dast-guard/control.sock"
	Unit       = "dast-guard"
	ProgramDir = "/usr/local/lib/dast"
	Program    = ProgramDir + "/dast"
	// Arg is the hidden argument that starts the service.
	Arg = "__guard"
)

// Services that can be protected. Each needs a detector in detect.go.
var Services = []string{"ssh"}

// Policy holds everything that can be configured. Times are in minutes.
type Policy struct {
	Version     int      `json:"version"`
	MaxFailures int      `json:"max_failures"`
	Window      int      `json:"window_minutes"`
	Ban         int      `json:"ban_minutes"`
	Progressive bool     `json:"progressive"` // double the time for each repetition
	MaxBan      int      `json:"max_ban_minutes"`
	Forget      int      `json:"forget_minutes"` // quiet time after which an address starts anew
	Allow       []string `json:"allow"`          // addresses and networks that are never blocked
	Services    []string `json:"services"`
}

// Default is the initial policy.
func Default() Policy {
	return Policy{Version: 1, MaxFailures: 5, Window: 10, Ban: 15, Progressive: true, MaxBan: 24 * 60, Forget: 24 * 60, Services: []string{"ssh"}}
}

// Longest time that can be set, one year.
const mostMinutes = 365 * 24 * 60

// Validate checks a policy and returns it in normal form.
func (p Policy) Validate() (Policy, error) {
	between := func(name string, v, lo, hi int) error {
		if v < lo || v > hi {
			return fmt.Errorf("%s must be from %d to %d", name, lo, hi)
		}
		return nil
	}
	if p.Version != 1 {
		return p, errors.New("the policy was written by another version of DAST")
	}
	err := errors.Join(between("failed attempts", p.MaxFailures, 1, 1000), between("time window", p.Window, 1, 24*60),
		between("blocking time", p.Ban, 1, mostMinutes), between("longest blocking time", p.MaxBan, p.Ban, mostMinutes), between("recovery time", p.Forget, 1, mostMinutes))
	if len(p.Services) == 0 {
		err = errors.Join(err, errors.New("choose at least one service"))
	}
	for _, s := range p.Services {
		if !slices.Contains(Services, s) {
			err = errors.Join(err, fmt.Errorf("the service %q cannot be protected", s))
		}
	}
	if len(p.Allow) > 1000 {
		err = errors.Join(err, errors.New("too many exceptions"))
	}
	var allow []string
	for _, s := range p.Allow {
		n, e := ParseNetwork(s)
		if e != nil {
			err = errors.Join(err, e)
		} else if t := short(n); !slices.Contains(allow, t) {
			allow = append(allow, t)
		}
	}
	p.Allow = allow
	return p, err
}

// ParseNetwork reads an address or a network.
func ParseNetwork(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	n, err := netip.ParsePrefix(s)
	if err != nil || n.Addr().Is4In6() {
		return n, fmt.Errorf("invalid address or network %q, expected for example 192.168.1.5 or 192.168.1.0/24", s)
	}
	if n.Bits() == 0 {
		return n, fmt.Errorf("%s covers every address, which would switch the protection off", s)
	}
	return n.Masked(), nil
}

// short writes a single address without its length.
func short(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// LoadPolicy reads the policy of this computer.
func LoadPolicy(f fsx.FS) (Policy, error) {
	b, err := f.ReadFile(PolicyPath)
	if err != nil {
		return Policy{}, err
	}
	return parsePolicy(b)
}

func parsePolicy(b []byte) (Policy, error) {
	var p Policy
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("%s: %w", PolicyPath, err)
	}
	return p.Validate()
}

func (p Policy) encode() []byte {
	b, _ := json.MarshalIndent(p, "", "  ") // plain data cannot fail
	return append(b, '\n')
}

func minutes(n int) time.Duration { return time.Duration(n) * time.Minute }

// Local describes addresses that cannot come from the internet, or returns "".
func Local(a netip.Addr) string {
	switch a = a.Unmap(); {
	case a.IsLoopback():
		return "this computer"
	case a.IsPrivate():
		return "private network"
	case a.IsLinkLocalUnicast():
		return "same network segment"
	}
	return ""
}
