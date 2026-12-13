package app

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/germanloera/dast/internal/guard"
)

func TestExportedEvents(t *testing.T) {
	l := []guard.Event{{Time: time.Unix(0, 0).UTC(), Kind: guard.Failure, Net: "192.0.2.1", User: `=HYPERLINK("x")`, Service: "ssh", Count: 1}, {Kind: guard.Blocked, User: "a,\"b"}}
	b, err := encodeEvents(l, true)
	if err != nil || !strings.Contains(string(b), `"'=HYPERLINK(""x"")"`) || !strings.Contains(string(b), `"a,""b"`) || strings.Count(string(b), "\n") != 3 {
		t.Errorf("%s %v", b, err)
	}
	if b, err = encodeEvents(l, false); err != nil || !strings.Contains(string(b), `"net": "192.0.2.1"`) {
		t.Errorf("%s %v", b, err)
	}
	if b, _ = encodeEvents([]guard.Event{}, false); string(b) != "[]\n" {
		t.Errorf("%q", b)
	}
}

// The screens must not call the protection active if it is not.
func TestProtectionStatus(t *testing.T) {
	v := guard.View{Installed: true, Problem: "the protection service is not running", Policy: guard.Default()}
	if s := guardDocument(v).Blocks[0].Facts[0]; !strings.Contains(s.Value, "not active") {
		t.Errorf("%+v", s)
	}
	v.Status = &guard.Status{Problem: "broken"}
	if s := guardDocument(v).Blocks[0].Facts[0]; s.Value != "NOT working" {
		t.Errorf("%+v", s)
	}
	b := guard.Ban{Net: netip.MustParsePrefix("2001:db8::/64")}
	if bannedName(b) != "2001:db8::/64" || timeLeft(b, time.Now()) != "until unblocked" {
		t.Error(bannedName(b))
	}
}
