package guard

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/users"
)

// session is an open login from another computer.
type session struct {
	user string
	addr netip.Addr
}

// sessions reads them from logind, as systemd's own library does: its D-Bus
// interface cannot be reached from the protected service. Systems without
// logind still keep the classic record that "who" shows.
func sessions(ctx context.Context, f fsx.FS, run execx.Runner) (out []session) {
	add := func(user, host string) {
		if a, err := netip.ParseAddr(strings.Trim(host, "()")); err == nil && user != "" {
			out = append(out, session{user, a.Unmap().WithZone("")})
		}
	}
	for _, p := range f.Glob("/run/systemd/sessions/*") {
		b, err := f.ReadFile(p)
		if err != nil || strings.HasSuffix(p, ".ref") || bytes.IndexByte(b, 0) >= 0 {
			continue
		}
		kv := map[string]string{}
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				kv[k] = strings.Trim(v, `"`)
			}
		}
		if kv["STATE"] != "closing" && kv["REMOTE"] == "1" {
			add(kv["USER"], kv["REMOTE_HOST"])
		}
	}
	if r, err := run.Run(ctx, execx.Cmd{Name: "who"}); err == nil {
		for _, l := range strings.Split(r.Stdout, "\n") {
			if x := strings.Fields(l); len(x) > 1 {
				add(x[0], x[len(x)-1])
			}
		}
	}
	return
}

// Admins returns the addresses from which administrators are logged in.
func Admins(ctx context.Context, f fsx.FS, run execx.Runner) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	db, err := users.Load(f)
	for _, s := range sessions(ctx, f, run) {
		// If the accounts cannot be read, everyone counts: it is better to
		// block too little than to lock the administrator out.
		if u := s.user; u == "root" || err != nil || db.IsAdmin(u) || db.User(u) == nil {
			out[s.addr] = u
		}
	}
	return out
}

// networks lists the private networks that this computer is part of, to offer
// them as exceptions. They are never trusted without being asked for.
func networks() (out []string) {
	l, _ := net.InterfaceAddrs()
	for _, a := range l {
		n, err := netip.ParsePrefix(a.String())
		if err == nil && n.Addr().IsPrivate() && !slices.Contains(out, n.Masked().String()) {
			out = append(out, n.Masked().String())
		}
	}
	return
}
