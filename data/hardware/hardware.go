// Package hardware holds tables that say which package fits which device.
package hardware

import "embed"

// FS contains the tables: a line "= package" and then what belongs to it.
//
//go:embed *.txt
var FS embed.FS
