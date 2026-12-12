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
	"github.com/germanloera/dast/internal/buildinfo"
	"github.com/germanloera/dast/internal/compatibility"
	"github.com/germanloera/dast/internal/detection"
)

func main() {
	version := flag.Bool("version", false, "print version information")
	report := flag.Bool("report", false, "print a system report and exit")
	asJSON := flag.Bool("json", false, "with --report, print JSON")
	flag.Parse()
	if *version {
		fmt.Println(buildinfo.String())
		return
	}
	if *report {
		r := detection.Detect(context.Background(), detection.NewHost(), 8*time.Second)
		if *asJSON {
			e := json.NewEncoder(os.Stdout)
			e.SetIndent("", "  ")
			e.Encode(struct {
				*detection.Report
				Compatibility compatibility.Profile `json:"compatibility"`
			}{r, compatibility.Resolve(r)})
			return
		}
		app.WriteReport(os.Stdout, r)
		return
	}
	fmt.Fprintln(os.Stderr, "dast: the interface is not implemented in this build")
	os.Exit(1)
}
