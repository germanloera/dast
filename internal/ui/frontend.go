package ui

import "runtime"

// Item is a menu entry with a short status.
type Item struct{ Label, Detail string }

// Field is one input of a form. Options makes it a choice.
type Field struct {
	Label   string
	Value   string
	Help    string
	Options []string
	Secret  bool // not shown while typing
	Check   func(string) error
}

// Frontend draws screens. Screens are ordinary functions that call these
// methods one after another; each call returns when the user has answered.
// When the user quits, the pending call ends the screen's goroutine, running
// its deferred functions, instead of returning.
type Frontend interface {
	// Run calls main and returns when it ends or the user quits.
	Run(main func()) error
	// Menu returns the chosen index, or false for "back". Long lists can be
	// filtered by the user.
	Menu(title, intro string, items []Item, back string) (int, bool)
	// Show displays a document until the user closes it.
	Show(Document)
	// Form returns the values of the fields, or false if cancelled.
	Form(title, intro string, fields []Field) ([]string, bool)
	// Checklist lets the user switch items on and off. It returns the new
	// state, or false if cancelled.
	Checklist(title, intro string, items []Item, on []bool) ([]bool, bool)
	// Confirm shows a plan. The default answer is no. If phrase is set, the
	// user must type it; what was typed is returned.
	Confirm(doc Document, action, phrase string) (typed string, ok bool)
	// Busy shows a notice while f runs.
	Busy(text string, f func())
	// Suspend hands the terminal to another program while f runs.
	Suspend(f func())
}

// Quit ends the calling screen. Frontends use it when the user leaves.
func Quit() { runtime.Goexit() }
