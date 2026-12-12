// Command dast is the Debian Another Setup Tool.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/germanloera/dast/internal/buildinfo"
)

func main() {
	version := flag.Bool("version", false, "print version information")
	flag.Parse()
	if *version {
		fmt.Println(buildinfo.String())
		return
	}
	fmt.Fprintln(os.Stderr, "dast: the interface is not implemented in this build")
	os.Exit(1)
}
