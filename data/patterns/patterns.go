// Package patterns holds the software patterns that come with DAST.
package patterns

import "embed"

// FS contains one JSON file per pattern.
//
//go:embed *.json
var FS embed.FS
