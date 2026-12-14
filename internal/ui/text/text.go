// Package text draws screens as plain lines with numbered menus. It works on
// serial consoles, dumb terminals and with screen readers.
package text

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/ui"
)

// Frontend is a ui.Frontend for line-oriented terminals.
type Frontend struct {
	in  *bufio.Reader
	out io.Writer
	// Size returns the columns and rows of the terminal. Zero rows mean that
	// output is never paused.
	Size func() (width, height int)
	// Echo switches the display of typed characters. It is nil if the input
	// is not a terminal.
	Echo func(on bool)
}

// New returns a text frontend.
func New(in io.Reader, out io.Writer) *Frontend {
	return &Frontend{in: bufio.NewReader(in), out: out, Size: func() (int, int) { return 0, 0 }}
}

var _ ui.Frontend = (*Frontend)(nil)

// Run implements ui.Frontend.
func (f *Frontend) Run(main func()) error {
	done := make(chan struct{})
	go func() {
		defer close(done)
		main()
	}()
	<-done
	return nil
}

// ask reads one line. End of input quits.
func (f *Frontend) ask(prompt string) string {
	fmt.Fprint(f.out, prompt)
	s, err := f.in.ReadString('\n')
	if err != nil && s == "" {
		fmt.Fprintln(f.out)
		ui.Quit()
	}
	return strings.TrimSpace(s)
}

func (f *Frontend) title(s string) {
	fmt.Fprintf(f.out, "\n%s\n%s\n", ui.Clean(s), strings.Repeat("=", len([]rune(s))))
}

// askSecret reads a line without showing it.
func (f *Frontend) askSecret(prompt string) string {
	if f.Echo != nil {
		f.Echo(false)
		defer func() {
			f.Echo(true)
			fmt.Fprintln(f.out)
		}()
	}
	fmt.Fprint(f.out, prompt)
	s, err := f.in.ReadString('\n')
	if err != nil && s == "" {
		ui.Quit()
	}
	return strings.TrimRight(s, "\r\n") // blanks may be part of a password
}

// maxListed keeps long lists from scrolling away; a filter finds the rest.
const maxListed = 60

// Menu implements ui.Frontend.
func (f *Frontend) Menu(title, intro string, items []ui.Item, back string) (int, bool) {
	filter := ""
	for {
		f.title(title)
		if intro != "" {
			fmt.Fprintln(f.out, ui.Clean(intro))
		}
		shown, matches := map[int]bool{}, 0
		var visible []ui.Item
		for n, i := range items {
			if !i.Match(filter) {
				continue
			}
			if matches++; matches <= maxListed {
				shown[n] = true
				visible = append(visible, i)
			}
		}
		w := ui.LabelWidth(visible)
		for n, i := range items {
			if !shown[n] {
				continue
			}
			fmt.Fprintf(f.out, "%3d. %s\n", ui.NumberAt(items, n), i.Row(w, false))
		}
		if filter != "" {
			fmt.Fprintf(f.out, "Filter %q: %d of %d entries. Enter / alone to show all.\n", ui.Clean(filter), matches, len(items))
		}
		if matches > maxListed {
			fmt.Fprintf(f.out, "Only the first %d of %d are listed.\n", maxListed, matches)
		}
		if len(items) > 15 {
			fmt.Fprintln(f.out, "Enter /text to show only matching entries.")
		}
		fmt.Fprintf(f.out, "  0. %s\n", back)
		s := f.ask("Choice: ")
		if t, ok := strings.CutPrefix(s, "/"); ok {
			filter = strings.TrimSpace(t)
			continue
		}
		n, err := strconv.Atoi(s)
		switch {
		case err == nil && n == 0:
			return 0, false
		case err == nil && ui.ByNumber(items, n) >= 0:
			return ui.ByNumber(items, n), true
		case s != "":
			fmt.Fprintf(f.out, "Please enter a number from 0 to %d.\n", len(items))
		}
	}
}

// Show implements ui.Frontend.
func (f *Frontend) Show(d ui.Document) {
	f.print(d)
	f.ask("\nPress Enter to go back: ")
}

func (f *Frontend) print(d ui.Document) {
	f.title(d.Title)
	width, height := f.Size()
	page, used := height-1, 3 // the title took three rows
	for _, l := range d.Lines() {
		rows := 1
		if n := len([]rune(l.Text)); width > 0 && n > width {
			rows = (n + width - 1) / width // the terminal wraps long lines
		}
		if page > 0 && used+rows > page {
			if strings.EqualFold(f.ask("-- Enter for more, q to skip the rest -- "), "q") {
				return
			}
			used = 0
		}
		used += rows
		fmt.Fprintln(f.out, l.Text)
	}
}

// Form implements ui.Frontend.
func (f *Frontend) Form(title, intro string, fields []ui.Field) ([]string, bool) {
	f.title(title)
	if intro != "" {
		fmt.Fprintln(f.out, ui.Clean(intro))
	}
	fmt.Fprintln(f.out, "Press Enter to keep the value in brackets, or type !cancel to cancel.")
	out := make([]string, len(fields))
	for i := range fields {
		d := fields[i]
		if d.Help != "" {
			fmt.Fprintln(f.out, "\n"+ui.Clean(d.Help))
		}
		for {
			prompt := d.Label
			if len(d.Options) > 0 {
				prompt += " (" + strings.Join(d.Options, "/") + ")"
			}
			var s string
			if d.Secret {
				s = f.askSecret(ui.Clean(prompt) + " (not shown): ")
			} else {
				s = f.ask(fmt.Sprintf("%s [%s]: ", ui.Clean(prompt), ui.Clean(d.Value)))
			}
			if s == "!cancel" {
				return nil, false
			}
			if s == "" {
				s = d.Value
			}
			var err error
			if len(d.Options) > 0 && !slices.Contains(d.Options, s) {
				err = fmt.Errorf("choose one of: %s", strings.Join(d.Options, ", "))
			} else if d.Check != nil {
				err = d.Check(s)
			}
			if err == nil {
				out[i] = s
				break
			}
			fmt.Fprintln(f.out, "Not accepted:", ui.Clean(err.Error()))
		}
	}
	return out, true
}

// Checklist implements ui.Frontend.
func (f *Frontend) Checklist(title, intro string, items []ui.Item, on []bool) ([]bool, bool) {
	on = slices.Clone(on)
	for {
		f.title(title)
		if intro != "" {
			fmt.Fprintln(f.out, ui.Clean(intro))
		}
		for n, i := range items {
			mark := " "
			if on[n] {
				mark = "x"
			}
			fmt.Fprintf(f.out, "%3d. [%s] %s  %s\n", n+1, mark, ui.Clean(i.Label), ui.Clean(i.Detail))
		}
		s := f.ask("Numbers to switch, Enter to continue, 0 to cancel: ")
		if s == "" {
			return on, true
		}
		for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' }) {
			n, err := strconv.Atoi(w)
			if err != nil || n < 0 || n > len(items) {
				fmt.Fprintf(f.out, "%q is not a number from 0 to %d.\n", ui.Clean(w), len(items))
				break
			}
			if n == 0 {
				return nil, false
			}
			on[n-1] = !on[n-1]
		}
	}
}

// Pick implements ui.Frontend.
func (f *Frontend) Pick(title, intro string, items []ui.Item, marks []bool, actions []ui.Action) (rune, int) {
	filter := ""
	for {
		f.title(title)
		if intro != "" {
			fmt.Fprintln(f.out, ui.Clean(intro))
		}
		matches := 0
		for n, i := range items {
			if !i.Match(filter) {
				continue
			}
			if matches++; matches > maxListed {
				continue
			}
			mark := ""
			if marks != nil {
				mark = "[ ] "
				if marks[n] {
					mark = "[x] "
				}
			}
			fmt.Fprintf(f.out, "%4d. %s%s  %s\n", n+1, mark, ui.Clean(i.Label), ui.Clean(i.Detail))
		}
		if matches > maxListed {
			fmt.Fprintf(f.out, "Only the first %d of %d are listed. Enter /text to show only matching entries.\n", maxListed, matches)
		}
		help := "Number to open"
		if marks != nil {
			help += ", m and numbers to mark"
		}
		for _, a := range actions {
			help += fmt.Sprintf(", %c %s", a.Key, strings.ToLower(a.Label))
		}
		s := f.ask(help + ", 0 back: ")
		if t, ok := strings.CutPrefix(s, "/"); ok {
			filter = strings.TrimSpace(t)
			continue
		}
		if t, ok := strings.CutPrefix(s, "m"); ok && marks != nil {
			for _, w := range strings.FieldsFunc(t, func(r rune) bool { return r == ' ' || r == ',' }) {
				n, err := strconv.Atoi(w)
				if err != nil || n < 1 || n > len(items) {
					fmt.Fprintf(f.out, "%q is not a number from 1 to %d.\n", ui.Clean(w), len(items))
					break
				}
				marks[n-1] = !marks[n-1]
			}
			continue
		}
		for _, a := range actions {
			if s == string(a.Key) {
				return a.Key, -1
			}
		}
		n, err := strconv.Atoi(s)
		switch {
		case err == nil && n == 0:
			return 0, -1
		case err == nil && n >= 1 && n <= len(items):
			return 0, n - 1
		case s != "":
			fmt.Fprintf(f.out, "%q is not one of the choices.\n", ui.Clean(s))
		}
	}
}

// tick is the time between two lines of progress.
var tick = 3 * time.Second

// Progress implements ui.Frontend. Ctrl-C cancels run instead of ending DAST.
func (f *Frontend) Progress(state func() ui.Status, run func(context.Context)) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	fmt.Fprintf(f.out, "\n%s (Ctrl-C cancels)\n", ui.Clean(state().Doc.Title))
	end, quiet := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(quiet)
		last := ""
		for {
			select {
			case <-end:
				return
			case <-time.After(tick):
			}
			if l := ui.Clean(state().Line); l != last {
				fmt.Fprintln(f.out, l)
				last = l
			}
		}
	}()
	defer func() { close(end); <-quiet }()
	run(ctx)
}

// Confirm implements ui.Frontend.
func (f *Frontend) Confirm(d ui.Document, action, phrase string) (string, bool) {
	f.print(d)
	if phrase != "" {
		s := f.ask(fmt.Sprintf("\nTo %s, type %q. Anything else cancels: ", action, phrase))
		return s, s == phrase
	}
	s := f.ask(fmt.Sprintf("\n%s now? Type yes to continue [no]: ", action))
	return "", strings.EqualFold(s, "yes")
}

// Busy implements ui.Frontend.
func (f *Frontend) Busy(text string, run func()) {
	fmt.Fprintln(f.out, text+" ...")
	run()
}

// Suspend implements ui.Frontend. Lines need no preparation.
func (f *Frontend) Suspend(run func()) { run() }
