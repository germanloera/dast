package ui

import (
	"context"
	"runtime"
)

// Item is a menu entry with a short status.
type Item struct {
	Label, Detail string
	// Number is what a person enters in Menu, if it is not the place in the
	// list. Either all items of a menu have one, or none.
	Number int
}

// number is the one of the item at place n.
func (i Item) number(n int) int {
	if i.Number > 0 {
		return i.Number
	}
	return n + 1
}

// Key is the shortcut of the item at place n: 1 to 9, then a to z, or 0.
func (i Item) Key(n int) rune {
	switch n = i.number(n); {
	case n <= 9:
		return rune('0' + n)
	case n <= 35:
		return rune('a' + n - 10)
	}
	return 0
}

// NumberAt is the number of the item at place n, and ByNumber finds it again.
func NumberAt(items []Item, n int) int { return items[n].number(n) }

// ByNumber returns -1 if no item has the number.
func ByNumber(items []Item, number int) int {
	for n, i := range items {
		if i.number(n) == number {
			return n
		}
	}
	return -1
}

// Field is one input of a form. Options makes it a choice.
type Field struct {
	Label   string
	Value   string
	Help    string
	Options []string
	Secret  bool // not shown while typing
	Check   func(string) error
}

// Action is an extra choice under a letter.
type Action struct {
	Key   rune
	Label string
}

// Status is a moment of something that takes long.
type Status struct {
	Line string // the most important, on one line
	Doc  Document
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
	// Pick is a menu for walking through long lists. Entries with a place in
	// marks can be marked, which changes marks; nil means none. It returns
	// the index of the opened entry and key 0, the key of an action, or
	// index -1 and key 0 for "back".
	Pick(title, intro string, items []Item, marks []bool, actions []Action) (key rune, n int)
	// Progress shows what state returns again and again while run works. The
	// context of run ends when the user cancels or quits.
	Progress(state func() Status, run func(context.Context))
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
