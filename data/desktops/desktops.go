// Package desktops holds the catalog of desktop environments.
package desktops

import "embed"

// FS contains one JSON file per desktop environment.
//
//go:embed *.json
var FS embed.FS
