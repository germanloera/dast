package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/operation"
)

// Operations on the health of disks.
const (
	HealthID = "storage.health"
	TestID   = "storage.test"
)

// HealthParams names the disk.
type HealthParams struct {
	Disk string `json:"disk"`
}

// Verdicts about a disk, the best first.
const (
	Good    = "good"
	Watch   = "needs attention"
	Failing = "FAILING"
	Unknown = "unknown"
)

// Health is what a disk says about itself.
type Health struct {
	Verdict string   `json:"verdict"`
	Reasons []string `json:"reasons,omitempty"`
	Model   string   `json:"model,omitempty"`
	Serial  string   `json:"serial,omitempty"`
	Celsius int      `json:"celsius,omitempty"`
	Hours   int      `json:"hours,omitempty"`
	Cycles  int      `json:"cycles,omitempty"`
	// Worn is how much of its expected life an SSD has used, in percent, or
	// -1 if it does not say.
	Worn int `json:"worn"`
	// Test tells about a self-test that runs now; Tests are the last ones.
	Test  string   `json:"test,omitempty"`
	Tests []string `json:"tests,omitempty"`
	// CanTest is set if the disk can test itself.
	CanTest bool   `json:"can_test,omitempty"`
	Time    string `json:"time,omitempty"` // of a long test
}

// smart is the part of the output of smartctl that DAST reads.
type smart struct {
	Smartctl struct {
		Messages []struct{ String, Severity string } `json:"messages"`
	} `json:"smartctl"`
	Model    string `json:"model_name"`
	Serial   string `json:"serial_number"`
	Protocol struct {
		Protocol string `json:"protocol"`
	} `json:"device"`
	Support *struct {
		Available, Enabled bool
	} `json:"smart_support"`
	Status *struct {
		Passed bool `json:"passed"`
	} `json:"smart_status"`
	Temperature struct{ Current int } `json:"temperature"`
	PowerOn     struct{ Hours int }   `json:"power_on_time"`
	Cycles      int                   `json:"power_cycle_count"`
	ATA         struct {
		SelfTest struct {
			Status struct {
				String    string `json:"string"`
				Remaining *int   `json:"remaining_percent"`
			} `json:"status"`
			Polling struct{ Extended int } `json:"polling_minutes"`
		} `json:"self_test"`
		Capabilities struct {
			SelfTests bool `json:"self_tests_supported"`
		} `json:"capabilities"`
	} `json:"ata_smart_data"`
	Attributes struct {
		Table []struct {
			ID         int    `json:"id"`
			Name       string `json:"name"`
			Value      int    `json:"value"`
			WhenFailed string `json:"when_failed"`
			Raw        struct {
				Value uint64 `json:"value"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	ATALog struct {
		Standard struct {
			Table []struct {
				Type   struct{ String string } `json:"type"`
				Status struct {
					String string
					Passed *bool
				} `json:"status"`
				Hours int `json:"lifetime_hours"`
			} `json:"table"`
		} `json:"standard"`
	} `json:"ata_smart_self_test_log"`
	NVMe *struct {
		Critical  int    `json:"critical_warning"`
		Spare     int    `json:"available_spare"`
		Threshold int    `json:"available_spare_threshold"`
		Used      int    `json:"percentage_used"`
		Errors    uint64 `json:"media_errors"`
	} `json:"nvme_smart_health_information_log"`
	NVMeLog *struct {
		Now struct {
			Value  int    `json:"value"`
			String string `json:"string"`
		} `json:"current_self_test_operation"`
		Percent int `json:"current_self_test_completion_percent"`
		Table   []struct {
			Code   struct{ String string } `json:"self_test_code"`
			Result struct {
				Value  int
				String string
			} `json:"self_test_result"`
			Hours int `json:"power_on_hours"`
		} `json:"table"`
	} `json:"nvme_self_test_log"`
}

// parseHealth judges the output of smartctl --json.
func parseHealth(out string) (Health, error) {
	var s smart
	h := Health{Verdict: Good, Worn: -1}
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		return h, fmt.Errorf("smartctl: %w", err)
	}
	h.Model, h.Serial, h.Celsius, h.Hours, h.Cycles = s.Model, s.Serial, s.Temperature.Current, s.PowerOn.Hours, s.Cycles
	note := func(verdict, format string, a ...any) {
		if h.Verdict != Failing {
			h.Verdict = verdict
		}
		h.Reasons = append(h.Reasons, fmt.Sprintf(format, a...))
	}
	if s.Status == nil {
		h.Verdict = Unknown
		h.Reasons = []string{"the disk does not say how it is. Disks in virtual machines and many USB cases do not"}
		for _, m := range s.Smartctl.Messages {
			h.Reasons = append(h.Reasons, m.String)
		}
		return h, nil
	}
	if !s.Status.Passed {
		note(Failing, "the disk itself expects to fail soon. Copy its data away now")
	}
	for _, a := range s.Attributes.Table {
		switch {
		case a.WhenFailed == "now":
			note(Failing, "%s is beyond its limit", a.Name)
		case a.ID == 5 && a.Raw.Value > 0:
			note(Watch, "%d damaged places were replaced by spare ones", a.Raw.Value)
		case a.ID == 197 && a.Raw.Value > 0:
			note(Watch, "%d places cannot be read at the moment", a.Raw.Value)
		case a.ID == 198 && a.Raw.Value > 0:
			note(Watch, "%d places could not be corrected", a.Raw.Value)
		case a.ID == 177 || a.ID == 231 || a.ID == 233 || a.ID == 202 || a.ID == 169:
			// Makers use these for the remaining life, starting at 100.
			if a.Value <= 100 && (h.Worn < 0 || 100-a.Value > h.Worn) {
				h.Worn = 100 - a.Value
			}
		}
	}
	if n := s.NVMe; n != nil {
		h.Worn = n.Used
		if n.Critical != 0 {
			note(Failing, "the disk reports a critical state (code %d). Copy its data away now", n.Critical)
		}
		if n.Spare < n.Threshold {
			note(Failing, "only %d%% of the spare places are left", n.Spare)
		}
		if n.Errors > 0 {
			note(Watch, "%d errors that could not be corrected", n.Errors)
		}
	}
	if h.Worn >= 90 {
		note(Watch, "%d%% of the expected life is used", h.Worn)
	}
	h.CanTest = s.ATA.Capabilities.SelfTests || s.NVMeLog != nil
	if m := s.ATA.SelfTest.Polling.Extended; m > 0 {
		h.Time = fmt.Sprintf("about %d minutes", m)
	}
	if r := s.ATA.SelfTest.Status.Remaining; r != nil && *r > 0 {
		h.Test = fmt.Sprintf("%d%% remain", *r)
	}
	for i, t := range s.ATALog.Standard.Table {
		if i == 0 && t.Status.Passed != nil && !*t.Status.Passed {
			note(Failing, "the last self-test failed: %s", t.Status.String)
		}
		h.Tests = append(h.Tests, fmt.Sprintf("%s: %s, after %d hours", t.Type.String, t.Status.String, t.Hours))
	}
	if l := s.NVMeLog; l != nil {
		if l.Now.Value != 0 {
			h.Test = fmt.Sprintf("%d%% done", l.Percent)
		}
		for i, t := range l.Table {
			if i == 0 && t.Result.Value >= 5 && t.Result.Value <= 7 {
				note(Failing, "the last self-test failed: %s", t.Result.String)
			}
			h.Tests = append(h.Tests, fmt.Sprintf("%s: %s, after %d hours", t.Code.String, t.Result.String, t.Hours))
		}
	}
	h.Tests = h.Tests[:min(len(h.Tests), 5)]
	return h, nil
}

// smartctl reads a disk. Its exit status is a set of warnings, which the
// output explains better.
func (s system) smartctl(ctx context.Context, disk string) (Health, error) {
	r, err := s.run.Run(ctx, cmd("smartctl", "--json", "--all", disk))
	if strings.TrimSpace(r.Stdout) == "" {
		return Health{}, err
	}
	return parseHealth(r.Stdout)
}

// aDisk checks that a path is a whole disk.
func (b *base) aDisk(ctx context.Context, env *operation.Env, p string) (*Node, error) {
	n, err := b.read(ctx, env, p)
	if err == nil && (n == nil || n.Type != "disk") {
		err = fmt.Errorf("%q is not a disk", p)
	}
	return n, errors.Join(err, b.v.need("smartctl"))
}

type health struct {
	base
	p   HealthParams
	out Health
}

func (*health) ID() string                                   { return HealthID }
func (*health) Level() operation.Level                       { return operation.ReadOnly }
func (*health) Verify(context.Context, *operation.Env) error { return nil }
func (h *health) Result() any                                { return h.out }
func (h *health) Validate(ctx context.Context, env *operation.Env) error {
	_, err := h.aDisk(ctx, env, h.p.Disk)
	return err
}
func (h *health) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Read the health of " + h.p.Disk}, nil
}
func (h *health) Apply(ctx context.Context, env *operation.Env) (err error) {
	h.out, err = of(env).smartctl(ctx, h.p.Disk)
	return
}

// TestParams starts a self-test of a disk.
type TestParams struct {
	Disk string `json:"disk"`
	Long bool   `json:"long,omitempty"`
}

type selfTest struct {
	base
	p TestParams
	n *Node
	h Health
}

func (*selfTest) ID() string             { return TestID }
func (*selfTest) Level() operation.Level { return operation.Reversible }

func (t *selfTest) Validate(ctx context.Context, env *operation.Env) (err error) {
	if t.n, err = t.aDisk(ctx, env, t.p.Disk); err != nil {
		return err
	}
	if t.h, err = of(env).smartctl(ctx, t.p.Disk); err != nil {
		return err
	}
	switch {
	case !t.h.CanTest:
		return errors.New("this disk cannot test itself")
	case t.h.Test != "":
		return fmt.Errorf("a self-test is running already: %s", t.h.Test)
	}
	return nil
}

func (t *selfTest) kind() string {
	if t.p.Long {
		return "long"
	}
	return "short"
}

func (t *selfTest) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Start the " + t.kind() + " self-test of " + t.v.identity(t.n), Commands: []string{"smartctl --test=" + t.kind() + " " + t.p.Disk},
		Undo: "the test is stopped", Warnings: []string{"the disk tests itself while it goes on working, only a little slower. Nothing on it is changed"}}
	if t.p.Long {
		p.Warnings = append(p.Warnings, "the long test reads everything and takes "+orNoTime(t.h.Time))
	}
	return p, nil
}

func orNoTime(s string) string {
	if s == "" {
		return "up to some hours"
	}
	return s
}

func (t *selfTest) Apply(ctx context.Context, env *operation.Env) error {
	return of(env).do(ctx, "smartctl", "--test="+t.kind(), t.p.Disk)
}

func (t *selfTest) Verify(ctx context.Context, env *operation.Env) error {
	for range 5 {
		h, err := of(env).smartctl(ctx, t.p.Disk)
		// A short test may be over already.
		if err != nil || h.Test != "" || len(h.Tests) > 0 && (len(t.h.Tests) == 0 || h.Tests[0] != t.h.Tests[0]) {
			return err
		}
		time.Sleep(time.Second)
	}
	return errors.New("the disk did not start the test")
}

func (t *selfTest) Rollback(ctx context.Context, env *operation.Env, _ string) error {
	return of(env).do(ctx, "smartctl", "--abort", t.p.Disk)
}

// VerifyUndo implements operation.UndoVerifier.
func (t *selfTest) VerifyUndo(ctx context.Context, env *operation.Env) error {
	h, err := of(env).smartctl(ctx, t.p.Disk)
	if err == nil && h.Test != "" {
		err = errors.New("the test still runs")
	}
	return err
}
