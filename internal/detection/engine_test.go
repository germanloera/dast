package detection

import (
	"context"
	"testing"
	"time"
)

func TestSlowAndCrashingProbes(t *testing.T) {
	release := make(chan struct{})
	stored := make(chan struct{})
	list := []probe{
		{"slow", func(context.Context, *Host) (Check, func(*Report)) {
			<-release // ignores its context, like a hung filesystem
			close(stored)
			return Check{Status: OK}, func(r *Report) { r.OS.Name = "late" }
		}},
		{"crash", func(context.Context, *Host) (Check, func(*Report)) { panic("boom") }},
		{"good", func(context.Context, *Host) (Check, func(*Report)) {
			return Check{Status: OK}, func(r *Report) { r.OS.ID = "x" }
		}},
	}
	r := detect(context.Background(), &Host{Now: time.Now}, 50*time.Millisecond, list)
	close(release)
	<-stored
	if r.Checks["slow"].Status != Unknown || r.Checks["crash"].Status != Unknown || r.Checks["good"].Status != OK {
		t.Fatalf("%+v", r.Checks)
	}
	if r.OS.Name != "" || r.OS.ID != "x" {
		t.Fatalf("%+v", r.OS)
	}
}
