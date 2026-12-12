package validation

import (
	"strings"
	"testing"
)

func TestValidators(t *testing.T) {
	cases := []struct {
		name      string
		fn        func(string) error
		good, bad []string
	}{
		{"hostname", Hostname, []string{"a", "srv-1.example.com"}, []string{"", "-a", "a-", "a..b", "a b", "a;id", strings.Repeat("a", 64)}},
		{"ip", IP, []string{"10.0.0.1", "::1"}, []string{"", "10.0.0", "10.0.0.256", "host"}},
		{"cidr", CIDR, []string{"10.0.0.0/8", "fd00::/8"}, []string{"10.0.0.0", "10.0.0.0/33"}},
		{"port", Port, []string{"1", "22", "65535"}, []string{"", "0", "65536", "-1", "22a"}},
		{"user", Username, []string{"ger", "_apt", "a-b"}, []string{"", "Root", "1a", "a b", "a:b", strings.Repeat("a", 33)}},
		{"path", AbsPath, []string{"/", "/etc/fstab"}, []string{"", "etc", "/etc/../x", "/etc/", "/a//b", "/a\nb"}},
		{"int", IntRange(1, 60), []string{"1", "60"}, []string{"", "0", "61", "x"}},
	}
	for _, c := range cases {
		for _, s := range c.good {
			if err := c.fn(s); err != nil {
				t.Errorf("%s(%q) = %v", c.name, s, err)
			}
		}
		for _, s := range c.bad {
			if c.fn(s) == nil {
				t.Errorf("%s(%q) accepted", c.name, s)
			}
		}
	}
}
