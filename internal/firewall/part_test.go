package firewall

import (
	"slices"
	"testing"
)

func TestLikeAndOnly(t *testing.T) {
	v := View{Tool: UFW, Active: true, Incoming: Deny, Rules: []Rule{
		{Action: Deny, Proto: "tcp", Ports: []string{"22"}, From: "192.0.2.7"},
		{Action: Deny, From: "192.0.2.8"},
		{Action: Limit, Ports: []string{"22"}},
		{Action: Allow, Proto: "tcp", Ports: []string{"20:30"}, From: "10.0.0.0/8"},
		{Action: Allow, Proto: "udp", Ports: []string{"22"}},
		{Action: Allow, Proto: "tcp", Ports: []string{"80"}},
		{Action: Allow, Proto: "tcp", Ports: []string{"22"}, Special: "x"},
	}}
	var got []string
	for _, e := range v.Like(22, 2022) {
		if e.Remove || e.Rule.validate() != nil {
			t.Errorf("%+v", e)
		}
		got = append(got, e.Rule.Action+" "+e.Rule.String())
	}
	if want := []string{"deny port 2022/tcp from 192.0.2.7", "limit port 2022/tcp from everybody", "allow port 2022/tcp from 10.0.0.0/8"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	a := v.with(v.Like(22, 2022))
	for _, from := range []string{"192.0.2.7", "192.0.2.8", "10.1.1.1", "198.51.100.1"} {
		if x, y := a.Decide(addr(from), 22, "tcp"), a.Decide(addr(from), 2022, "tcp"); x != y {
			t.Errorf("%s: %s and %s", from, x, y)
		}
	}
	out, stay := v.Only(22)
	if len(out) != 1 || out[0].Rule.From != "192.0.2.7" || !out[0].Remove || len(stay) != 3 {
		t.Errorf("%+v %q", out, stay)
	}

	// firewalld knows SSH as a service.
	f := View{Tool: Firewalld, Active: true, Incoming: Deny, Zones: []string{"public"}, Rules: []Rule{{Action: Allow, Service: "ssh", Proto: "tcp", Ports: []string{"22"}, Zone: "public"}}}
	l := f.Like(22, 2022)
	if len(l) != 1 || l[0].Rule.Service != "" || l[0].Rule.Zone != "public" || f.with(l).Public(2022, "tcp") != "everybody" {
		t.Errorf("%+v", l)
	}
	if out, _ := f.Only(22); len(out) != 1 || out[0].Rule.Service != "ssh" {
		t.Errorf("%+v", out)
	}
}
