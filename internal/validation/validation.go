// Package validation checks user input before it reaches an operation.
package validation

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var (
	labelRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	userRE  = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// Hostname accepts an RFC 1123 host name.
func Hostname(s string) error {
	if s == "" || len(s) > 253 {
		return errors.New("host name must be 1 to 253 characters long")
	}
	for _, l := range strings.Split(s, ".") {
		if !labelRE.MatchString(l) {
			return fmt.Errorf("invalid host name part %q", l)
		}
	}
	return nil
}

// IP accepts an IPv4 or IPv6 address.
func IP(s string) error {
	if _, err := netip.ParseAddr(s); err != nil {
		return fmt.Errorf("invalid IP address %q", s)
	}
	return nil
}

// CIDR accepts a network in prefix notation.
func CIDR(s string) error {
	if _, err := netip.ParsePrefix(s); err != nil {
		return fmt.Errorf("invalid network %q, expected for example 192.168.1.0/24", s)
	}
	return nil
}

// Port accepts a TCP or UDP port number.
func Port(s string) error {
	if _, err := strconv.ParseUint(s, 10, 16); err != nil || strings.TrimLeft(s, "0") == "" {
		return fmt.Errorf("invalid port %q, expected 1 to 65535", s)
	}
	return nil
}

// Username accepts the conservative form used by Debian's adduser.
func Username(s string) error {
	if !userRE.MatchString(s) {
		return fmt.Errorf("invalid user name %q", s)
	}
	return nil
}

// AbsPath accepts a clean absolute path without control characters.
func AbsPath(s string) error {
	if !path.IsAbs(s) {
		return fmt.Errorf("path %q must be absolute", s)
	}
	if path.Clean(s) != s {
		return fmt.Errorf("path %q must not contain '..', '.', or repeated or trailing slashes", s)
	}
	if strings.ContainsFunc(s, unicode.IsControl) {
		return errors.New("path must not contain control characters")
	}
	return nil
}

// IntRange returns a check for whole numbers between lo and hi.
func IntRange(lo, hi int) func(string) error {
	return func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < lo || n > hi {
			return fmt.Errorf("enter a whole number from %d to %d", lo, hi)
		}
		return nil
	}
}
