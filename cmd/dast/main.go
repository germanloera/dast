// Command dast is the Debian Another Setup Tool.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/germanloera/dast/internal/app"
	"github.com/germanloera/dast/internal/bootstrap"
	"github.com/germanloera/dast/internal/buildinfo"
	"github.com/germanloera/dast/internal/compatibility"
	"github.com/germanloera/dast/internal/config"
	"github.com/germanloera/dast/internal/detection"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/guard"
	"github.com/germanloera/dast/internal/hardware"
	"github.com/germanloera/dast/internal/operation"
	"github.com/germanloera/dast/internal/permissions"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "dast:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == permissions.HelperArg {
		if len(args) == 3 && args[1] == permissions.TrialArg {
			return bootstrap.Trial(args[2])
		}
		if len(args) == 2 && args[1] == permissions.FollowArg {
			return bootstrap.Follow()
		}
		return bootstrap.Helper(len(args) == 2 && args[1] == permissions.DetachedArg)
	}
	if len(args) == 1 && args[0] == operation.StartArg {
		return bootstrap.Return()
	}
	if len(args) == 1 && (args[0] == hardware.CheckArg || args[0] == hardware.ScreenArg) {
		return bootstrap.CheckDriver(args[0] == hardware.ScreenArg)
	}
	if len(args) == 1 && args[0] == guard.Arg {
		return guard.Run()
	}
	fl := flag.NewFlagSet("dast", flag.ExitOnError)
	version := fl.Bool("version", false, "print version information and exit")
	report := fl.Bool("report", false, "print a system report and exit; changes nothing")
	asJSON := fl.Bool("json", false, "with --report or --audit, print JSON")
	check := fl.Bool("audit", false, "print a security audit and exit; changes nothing; needs root to see everything")
	text := fl.Bool("text", false, "use numbered text menus instead of the full-screen interface")
	dryRun := fl.Bool("dry-run", false, "show what would be done without changing anything")
	fl.Usage = func() {
		fmt.Fprintln(fl.Output(), "DAST - Debian Another Setup Tool\n\nUsage: dast [options]\n\nWithout options the interactive interface starts.")
		fl.PrintDefaults()
	}
	fl.Parse(args) // exits on errors
	switch {
	case fl.NArg() > 0:
		return fmt.Errorf("unexpected argument %q; see dast --help", fl.Arg(0))
	case *asJSON && !*report && !*check:
		return fmt.Errorf("--json works only together with --report or --audit")
	case *report && *check:
		return fmt.Errorf("choose either --report or --audit")
	case *version:
		fmt.Println(buildinfo.String())
		return nil
	case *report:
		return printReport(*asJSON)
	case *check:
		return printAudit(*asJSON)
	}
	return bootstrap.Run(bootstrap.Options{Text: *text, DryRun: *dryRun})
}

func printAudit(asJSON bool) error {
	r, err := bootstrap.Audit()
	if err != nil {
		return err
	}
	if !asJSON {
		app.WriteAudit(os.Stdout, r)
		return nil
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(r)
}

func printReport(asJSON bool) error {
	c, warnings := config.Load(fsx.New("/"), bootstrap.UserConfig())
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "dast:", w)
	}
	r := detection.Detect(context.Background(), detection.NewHost(), time.Duration(c.ProbeTimeout)*time.Second)
	if !asJSON {
		app.WriteReport(os.Stdout, r)
		return nil
	}
	e := json.NewEncoder(os.Stdout)
	e.SetIndent("", "  ")
	return e.Encode(struct {
		*detection.Report
		Compatibility compatibility.Profile `json:"compatibility"`
	}{r, compatibility.Resolve(r)})
}
