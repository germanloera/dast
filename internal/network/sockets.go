package network

import (
	"errors"
	"io/fs"
	"net/netip"
	"strings"

	"github.com/germanloera/dast/internal/fsx"
)

// Socket is an entry of the kernel's table of TCP connections.
type Socket struct {
	Local, Remote netip.AddrPort
	Listening     bool // else it is an open connection
}

// Sockets reads listening sockets and open connections, which everyone may.
func Sockets(f fsx.FS) (out []Socket, err error) {
	for i, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := f.ReadFile(p)
		if i == 1 && errors.Is(err, fs.ErrNotExist) {
			break // no IPv6
		}
		if err != nil {
			return nil, err
		}
		for n, l := range strings.Split(string(b), "\n") {
			x := strings.Fields(l)
			if n == 0 || len(x) < 4 || x[3] != "01" && x[3] != "0A" {
				continue
			}
			s := Socket{Listening: x[3] == "0A"}
			if s.Local, err = socket(x[1]); err != nil {
				return nil, err
			}
			if s.Remote, err = socket(x[2]); err != nil {
				return nil, err
			}
			out = append(out, s)
		}
	}
	return out, nil
}

// InUse finds a listening socket on a TCP port.
func InUse(f fsx.FS, port int) (bool, error) {
	l, err := Sockets(f)
	for _, s := range l {
		if s.Listening && int(s.Local.Port()) == port {
			return true, err
		}
	}
	return false, err
}
