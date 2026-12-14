package cockpit

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/network"
	"github.com/germanloera/dast/internal/operation"
)

// Certificate is what a browser gets to see.
type Certificate struct {
	Address     string // where it was seen
	Subject     string
	Issuer      string
	Names       []string
	Until       time.Time
	Fingerprint string // SHA-256, to compare with the one in the browser
	// Trusted is set if this computer accepts it for Name. Why says why not.
	Trusted bool
	Own     bool // signed by itself
	Why     string
	Version string // of TLS
	Status  int    // of the page
}

// Check is the answer of cockpit.check.
type Check struct {
	Certificates []Certificate
	// Plain says what happens to connections without encryption from outside.
	Plain    string
	Troubles []string
}

// Probe connects over HTTPS and reads the first page. Tests replace it.
//
// The certificate is usually one that Cockpit signed itself, which is exactly
// what should be looked at. So the connection is made in any case, nothing
// secret is sent over it, and the certificate is judged afterwards.
var Probe = func(ctx context.Context, addr string) (c Certificate, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
	n, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return c, err
	}
	defer n.Close()
	s := n.(*tls.Conn).ConnectionState()
	if len(s.PeerCertificates) == 0 {
		return c, errors.New("there is no certificate")
	}
	c = judge(s.PeerCertificates, nil)
	c.Address, c.Version = addr, tls.VersionName(s.Version)
	c.Status, _, err = first(ctx, &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return n, nil }}, "https://"+addr+"/")
	return c, err
}

// first reads a page without following it elsewhere.
func first(ctx context.Context, t *http.Transport, url string) (status int, to string, err error) {
	defer t.CloseIdleConnections()
	h := http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	q, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, "", err
	}
	r, err := h.Do(q)
	if err != nil {
		return 0, "", err
	}
	defer r.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
	return r.StatusCode, r.Header.Get("Location"), nil
}

// judge reads a chain of certificates, the one of the server first. roots is
// nil for those of this computer.
func judge(chain []*x509.Certificate, roots *x509.CertPool) Certificate {
	x := chain[0]
	c := Certificate{Subject: x.Subject.String(), Issuer: x.Issuer.String(), Names: slices.Clone(x.DNSNames), Until: x.NotAfter,
		Fingerprint: strings.TrimSuffix(strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(x.Raw)), " ", ":"), ":")}
	for _, a := range x.IPAddresses {
		c.Names = append(c.Names, a.String())
	}
	c.Own = x.CheckSignatureFrom(x) == nil || x.Subject.String() == x.Issuer.String()
	between := x509.NewCertPool()
	for _, y := range chain[1:] {
		between.AddCert(y)
	}
	if _, err := x.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between}); err != nil {
		c.Why = err.Error()
	} else {
		c.Trusted = true
	}
	return c
}

// open looks in the kernel whether the port is open only where it should be.
func (d dropIn) open(env *operation.Env) error {
	l, err := network.Sockets(env.FS)
	if err != nil {
		return err
	}
	for _, s := range l {
		if s.Listening && int(s.Local.Port()) == d.port && !slices.Contains(d.addrs, s.Local.Addr()) {
			return fmt.Errorf("port %d is also open on %s", d.port, s.Local.Addr())
		}
	}
	return nil
}

// unencrypted asks without encryption. Cockpit accepts that from this computer
// itself, so only an address that others use tells something.
var unencrypted = func(ctx context.Context, addr string) (int, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return first(ctx, &http.Transport{}, "http://"+addr+"/")
}

func check(ctx context.Context, env *operation.Env) (c Check, err error) {
	v, err := Look(ctx, env)
	switch {
	case err != nil:
		return c, err
	case !v.Installed:
		return c, errAbsent
	case !v.Active:
		return c, errors.New("Cockpit is switched off")
	}
	for _, l := range v.Listen {
		a, err := netip.ParseAddrPort(l)
		if err != nil { // only a number: every address
			p, err := portOf(l)
			if err != nil || strings.HasPrefix(l, "/") {
				continue
			}
			a = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(p))
		}
		if a.Addr().IsUnspecified() {
			a = netip.AddrPortFrom(map[bool]netip.Addr{true: netip.MustParseAddr("127.0.0.1"), false: netip.IPv6Loopback()}[a.Addr().Is4()], a.Port())
		}
		x, err := Probe(ctx, a.String())
		if err != nil {
			c.Troubles = append(c.Troubles, a.String()+": "+err.Error())
			continue
		}
		c.Certificates = append(c.Certificates, x)
		if !a.Addr().IsLoopback() && c.Plain == "" {
			switch n, to, err := unencrypted(ctx, a.String()); {
			case err != nil:
				c.Plain = "are refused"
			case strings.HasPrefix(to, "https://"):
				c.Plain = "are sent on to HTTPS"
			default:
				c.Plain = fmt.Sprintf("ARE ANSWERED without encryption (status %d)", n)
			}
		}
	}
	if c.Plain == "" {
		c.Plain = map[bool]string{true: "are accepted by the settings", false: "are refused by the settings, except from this computer itself"}[v.Settings.Plain]
	}
	return c, nil
}
