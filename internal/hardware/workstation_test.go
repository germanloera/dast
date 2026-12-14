package hardware

import (
	"context"
	"os"
	"testing"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
)

// TestThisComputer prints what DAST finds here. It only reads.
func TestThisComputer(t *testing.T) {
	if os.Getenv("DAST_TEST_HARDWARE") == "" {
		t.Skip("set DAST_TEST_HARDWARE to look at this computer")
	}
	v, err := Read(context.Background(), execx.System{}, fsx.New("/"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s, kernel %s, log: %q", v.Family, v.Kernel, v.NoLog)
	for _, d := range v.Devices {
		t.Logf("%-20s %-13s %s %-38.38s drv=%q mod=%q %s fits=%v miss=%v pkg=%v", d.Kind, d.Slot, d.ID, d.Title(), d.Driver, d.Module, d.State, d.Fits, d.Missing, d.Packages)
	}
	t.Logf("other: %v", v.Other)
}
