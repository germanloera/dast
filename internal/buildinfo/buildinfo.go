// Package buildinfo holds version metadata injected by the linker.
package buildinfo

import (
	"fmt"
	"runtime"
)

// These are set with -ldflags -X by the Makefile.
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// String returns a one-line description of this build.
func String() string {
	return fmt.Sprintf("dast %s (commit %s, source date %s, %s, %s/%s)",
		Version, Commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
