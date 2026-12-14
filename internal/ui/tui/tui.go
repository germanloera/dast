// Package tui draws screens full-screen with keyboard navigation.
package tui

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/germanloera/dast/internal/ui"
)

// Frontend is a ui.Frontend for full-screen terminals.
type Frontend struct {
	app    *tview.Application
	frame  *tview.Flex
	top    *tview.TextView
	footer *tview.TextView
	color  bool
	closed chan struct{}
	once   sync.Once
}

var _ ui.Frontend = (*Frontend)(nil)

// New returns a full-screen frontend. header is shown on the top line. screen
// is nil except in tests.
func New(header string, color bool, screen tcell.Screen) *Frontend {
	f := &Frontend{app: tview.NewApplication(), color: color, closed: make(chan struct{})}
	if screen != nil {
		f.app.SetScreen(screen)
	}
	if color {
		tview.Styles.PrimitiveBackgroundColor = tcell.ColorDefault
		tview.Styles.ContrastBackgroundColor = tcell.ColorNavy
		tview.Styles.TitleColor = tcell.ColorYellow
	} else {
		d := tcell.ColorDefault
		tview.Styles = tview.Theme{PrimitiveBackgroundColor: d, ContrastBackgroundColor: d, MoreContrastBackgroundColor: d,
			BorderColor: d, TitleColor: d, GraphicsColor: d, PrimaryTextColor: d, SecondaryTextColor: d,
			TertiaryTextColor: d, InverseTextColor: d, ContrastSecondaryTextColor: d}
	}
	f.top = tview.NewTextView().SetText(" " + ui.Clean(header))
	f.top.SetTextStyle(f.bar())
	f.footer = tview.NewTextView()
	f.footer.SetTextStyle(tcell.StyleDefault.Bold(true))
	f.frame = tview.NewFlex().SetDirection(tview.FlexRow)
	f.set(tview.NewBox(), "")
	return f
}

func (f *Frontend) bar() tcell.Style {
	if f.color {
		return tcell.StyleDefault.Foreground(tcell.ColorWhite).Background(tcell.ColorNavy).Bold(true)
	}
	return tcell.StyleDefault.Reverse(true)
}

// Run implements ui.Frontend. If the user quits during an operation, it waits
// for that operation to finish.
func (f *Frontend) Run(main func()) error {
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer f.app.Stop()
		main()
	}()
	err := f.app.Run()
	f.once.Do(func() { close(f.closed) })
	if err != nil {
		return err // the screen could not be opened, so main is still waiting
	}
	<-finished
	return nil
}

// Stop closes the interface, for example on SIGTERM.
func (f *Frontend) Stop() { f.app.Stop() }

// present shows p and waits for an answer. build receives the function that
// delivers it.
func present[T any](f *Frontend, hint string, build func(answer func(T)) tview.Primitive) T {
	ch := make(chan T, 1)
	answer := func(v T) {
		select {
		case ch <- v:
		default: // a second key press before the screen changed
		}
	}
	f.update(func() { f.set(build(answer), hint) })
	select {
	case v := <-ch:
		return v
	case <-f.closed:
		ui.Quit()
		panic("unreachable")
	}
}

// update runs fn in the drawing goroutine, redraws, and waits for both. If
// the interface closes first, nobody would run fn, so the screen ends.
func (f *Frontend) update(fn func()) {
	done := make(chan struct{})
	go func() {
		f.app.QueueUpdateDraw(fn)
		close(done)
	}()
	select {
	case <-done:
	case <-f.closed:
		ui.Quit()
	}
}

func (f *Frontend) set(p tview.Primitive, hint string) {
	f.footer.SetText(" " + hint)
	f.frame.Clear().AddItem(f.top, 1, 0, false).AddItem(p, 0, 1, true).AddItem(f.footer, 1, 0, false)
	f.app.SetRoot(f.frame, true) // also moves the focus into p
}

func titled(b *tview.Box, title string) {
	b.SetBorder(true).SetTitle(" "+tview.Escape(ui.Clean(title))+" ").SetBorderPadding(0, 0, 1, 1)
}

// Menu implements ui.Frontend.
func (f *Frontend) Menu(title, intro string, items []ui.Item, back string) (int, bool) {
	long := len(items) > 26 // shorter ones have a letter for every entry
	hint := "Up/Down select   Enter open   Esc " + strings.ToLower(back) + "   Ctrl-C quit"
	if long {
		hint = "Up/Down select   Enter open   / filter   Esc " + strings.ToLower(back) + "   Ctrl-C quit"
	}
	n := present(f, hint, func(answer func(int)) tview.Primitive {
		l := f.list(title)
		w := ui.LabelWidth(items)
		fill := func(filter string) {
			l.Clear()
			for k, i := range items {
				if !i.Match(filter) {
					continue
				}
				key := i.Key(l.GetItemCount())
				if long && key > '9' {
					key = 0
				}
				l.AddItem(i.Row(w, true), "", key, func() { answer(k) })
			}
			l.AddItem(back, "", '0', func() { answer(-1) })
		}
		fill("")
		l.SetDrawFunc(func(s tcell.Screen, x, y, w, h int) (int, int, int, int) {
			// The list does not show by itself that it goes on.
			from, _ := l.GetOffset()
			from = max(min(from, l.GetCurrentItem()), l.GetCurrentItem()-(h-2)+1)
			if n := l.GetItemCount() - from - (h - 2); n > 0 {
				tview.Print(s, fmt.Sprintf(" %d more below ", n), x+1, y+h-1, w-4, tview.AlignRight, tcell.ColorDefault)
			}
			return x + 2, y + 1, w - 4, h - 2
		})
		l.SetDoneFunc(func() { answer(-1) })
		page := tview.NewFlex().SetDirection(tview.FlexRow)
		if intro != "" {
			t := tview.NewTextView().SetText(ui.Clean(intro)).SetWordWrap(true)
			t.SetBorderPadding(0, 0, 2, 2)
			page.AddItem(t, 3, 0, false)
		}
		page.AddItem(l, 0, 1, true)
		if long {
			in := tview.NewInputField().SetLabel(" Filter: ")
			in.SetFieldStyle(tcell.StyleDefault.Underline(true))
			in.SetChangedFunc(fill)
			in.SetDoneFunc(func(k tcell.Key) {
				if k == tcell.KeyEscape {
					in.SetText("")
				}
				f.app.SetFocus(l)
			})
			page.AddItem(in, 1, 0, false)
			l.SetInputCapture(func(e *tcell.EventKey) *tcell.EventKey {
				if e.Key() == tcell.KeyRune && e.Rune() == '/' {
					f.app.SetFocus(in)
					return nil
				}
				return e
			})
		}
		return page
	})
	return n, n >= 0
}

func (f *Frontend) list(title string) *tview.List {
	l := tview.NewList().ShowSecondaryText(false).SetHighlightFullLine(true).SetUseStyleTags(false, false)
	l.SetSelectedStyle(f.selected())
	l.SetMainTextStyle(tcell.StyleDefault)
	titled(l.Box, title)
	return l
}

// Checklist implements ui.Frontend.
func (f *Frontend) Checklist(title, intro string, items []ui.Item, on []bool) ([]bool, bool) {
	on = slices.Clone(on)
	ok := present(f, "Up/Down select   Space switch   Enter continue   Esc cancel", func(answer func(bool)) tview.Primitive {
		l := f.list(title)
		w := ui.LabelWidth(items)
		label := func(k int) string {
			mark := "[ ]"
			if on[k] {
				mark = "[x]"
			}
			return mark + " " + items[k].Row(w, true)
		}
		for k := range items {
			l.AddItem(label(k), "", 0, nil)
		}
		l.SetInputCapture(func(e *tcell.EventKey) *tcell.EventKey {
			switch {
			case e.Key() == tcell.KeyRune && e.Rune() == ' ':
				k := l.GetCurrentItem()
				on[k] = !on[k]
				l.SetItemText(k, label(k), "")
				return nil
			case e.Key() == tcell.KeyEnter:
				answer(true)
				return nil
			}
			return e
		})
		l.SetDoneFunc(func() { answer(false) })
		t := tview.NewTextView().SetText(ui.Clean(intro)).SetWordWrap(true)
		t.SetBorderPadding(0, 0, 2, 2)
		return tview.NewFlex().SetDirection(tview.FlexRow).AddItem(t, 3, 0, false).AddItem(l, 0, 1, true)
	})
	if !ok {
		return nil, false
	}
	return on, true
}

type picked struct {
	key rune
	n   int
}

// Pick implements ui.Frontend.
func (f *Frontend) Pick(title, intro string, items []ui.Item, marks []bool, actions []ui.Action) (rune, int) {
	hint := "Enter open   "
	if marks != nil {
		hint += "Space mark   "
	}
	for _, a := range actions {
		hint += string(a.Key) + " " + strings.ToLower(a.Label) + "   "
	}
	p := present(f, hint+"/ filter   Esc back", func(answer func(picked)) tview.Primitive {
		l := f.list(title)
		w := ui.LabelWidth(items)
		var shown []int
		label := func(k int) string {
			mark := ""
			if marks != nil {
				mark = "[ ] "
				if marks[k] {
					mark = "[x] "
				}
			}
			return mark + items[k].Row(w, true)
		}
		fill := func(filter string) {
			l.Clear()
			shown = shown[:0]
			for k, i := range items {
				if i.Match(filter) {
					shown = append(shown, k)
					l.AddItem(label(k), "", 0, func() { answer(picked{0, k}) })
				}
			}
		}
		fill("")
		l.SetDoneFunc(func() { answer(picked{0, -1}) })
		in := tview.NewInputField().SetLabel(" Filter: ")
		in.SetFieldStyle(tcell.StyleDefault.Underline(true))
		in.SetChangedFunc(fill)
		in.SetDoneFunc(func(k tcell.Key) {
			if k == tcell.KeyEscape {
				in.SetText("")
			}
			f.app.SetFocus(l)
		})
		l.SetInputCapture(func(e *tcell.EventKey) *tcell.EventKey {
			if e.Key() != tcell.KeyRune {
				return e
			}
			switch r := e.Rune(); {
			case r == '/':
				f.app.SetFocus(in)
			case r == ' ' && marks != nil && len(shown) > 0:
				at := l.GetCurrentItem()
				k := shown[at]
				marks[k] = !marks[k]
				l.SetItemText(at, label(k), "")
				l.SetCurrentItem(min(at+1, len(shown)-1))
			default:
				for _, a := range actions {
					if r == a.Key {
						answer(picked{a.Key, -1})
					}
				}
			}
			return nil
		})
		t := tview.NewTextView().SetText(ui.Clean(intro)).SetWordWrap(true)
		t.SetBorderPadding(0, 0, 2, 2)
		return tview.NewFlex().SetDirection(tview.FlexRow).AddItem(t, 2, 0, false).AddItem(l, 0, 1, true).AddItem(in, 1, 0, false)
	})
	return p.key, p.n
}

// Progress implements ui.Frontend.
func (f *Frontend) Progress(state func() ui.Status, run func(context.Context)) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const hint = "Up/Down scroll   c cancel"
	var t *tview.TextView
	asked := false
	draw := func() {
		x, y := t.GetScrollOffset()
		t.SetText(f.layout(state().Doc)).ScrollTo(x, y)
	}
	f.update(func() {
		t = f.view(state().Doc, true)
		t.SetInputCapture(func(e *tcell.EventKey) *tcell.EventKey {
			switch {
			case e.Key() == tcell.KeyRune && e.Rune() == 'c' || e.Key() == tcell.KeyEscape:
				// A second key press confirms.
				if asked = !asked; asked {
					f.footer.SetText(" Press c again to cancel, any other key to go on")
				} else {
					f.footer.SetText(" Cancelling ...")
					cancel()
				}
				return nil
			case asked:
				asked = false
				f.footer.SetText(" " + hint)
				return nil
			}
			return e
		})
		f.set(t, hint)
	})
	end, quiet := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(quiet)
		for {
			select {
			case <-end:
				return
			case <-f.closed:
				cancel()
				return
			case <-time.After(300 * time.Millisecond):
				go f.app.QueueUpdateDraw(draw) // nobody takes it once the interface is closed
			}
		}
	}()
	run(ctx)
	close(end)
	<-quiet
	select {
	case <-f.closed:
		ui.Quit()
	default:
	}
}

func (f *Frontend) selected() tcell.Style {
	if f.color {
		return tcell.StyleDefault.Foreground(tcell.ColorBlack).Background(tcell.ColorTeal)
	}
	return tcell.StyleDefault.Reverse(true)
}

func (f *Frontend) view(d ui.Document, wrap bool) *tview.TextView {
	t := tview.NewTextView().SetDynamicColors(true).SetWrap(wrap).SetWordWrap(wrap)
	t.SetText(f.layout(d))
	titled(t.Box, d.Title)
	return t
}

// layout returns the text of a document for a view.
func (f *Frontend) layout(d ui.Document) string {
	var b strings.Builder
	for i, l := range d.Lines() {
		if i == 0 && l.Text == "" {
			continue
		}
		s := tview.Escape(l.Text)
		if l.Heading {
			s = "[::b]" + s + "[::-]"
		}
		b.WriteString(s + "\n")
	}
	return b.String()
}

// Show implements ui.Frontend.
func (f *Frontend) Show(d ui.Document) {
	present(f, "Arrows/PgUp/PgDn scroll   Home/End jump   Esc or Enter back", func(answer func(bool)) tview.Primitive {
		// Tables scroll sideways; anything else wraps.
		wrap := true
		for _, b := range d.Blocks {
			wrap = wrap && len(b.Rows) == 0
		}
		t := f.view(d, wrap)
		t.SetDoneFunc(func(tcell.Key) { answer(true) })
		t.SetInputCapture(func(e *tcell.EventKey) *tcell.EventKey {
			if e.Key() == tcell.KeyRune && e.Rune() == 'q' {
				answer(true)
				return nil
			}
			return e
		})
		return t
	})
}

func (f *Frontend) styleForm(form *tview.Form) {
	form.SetButtonActivatedStyle(f.selected()).SetButtonStyle(tcell.StyleDefault.Bold(true))
	if f.color {
		form.SetFieldStyle(tcell.StyleDefault.Foreground(tcell.ColorWhite).Background(tcell.ColorNavy))
	} else {
		form.SetFieldStyle(tcell.StyleDefault.Underline(true))
	}
}

// Form implements ui.Frontend.
func (f *Frontend) Form(title, intro string, fields []ui.Field) ([]string, bool) {
	out := present(f, "Tab next field   Enter choose   Esc cancel", func(answer func([]string)) tview.Primitive {
		form := tview.NewForm()
		f.styleForm(form)
		msg := tview.NewTextView().SetWordWrap(true)
		msg.SetBorderPadding(0, 0, 2, 2)
		var help strings.Builder
		help.WriteString(ui.Clean(intro))
		for _, d := range fields {
			if d.Help != "" {
				help.WriteString("\n" + ui.Clean(d.Label) + ": " + ui.Clean(d.Help))
			}
		}
		msg.SetText(help.String())
		for _, d := range fields {
			if len(d.Options) > 0 {
				cur := 0
				for i, o := range d.Options {
					if o == d.Value {
						cur = i
					}
				}
				dd := tview.NewDropDown().SetLabel(d.Label+" ").SetOptions(d.Options, nil).SetCurrentOption(cur)
				dd.SetListStyles(tcell.StyleDefault, f.selected())
				dd.SetFocusedStyle(f.selected())
				form.AddFormItem(dd)
			} else if d.Secret {
				form.AddPasswordField(d.Label+" ", "", 0, '*', nil)
			} else {
				form.AddInputField(d.Label+" ", d.Value, 0, nil, nil)
			}
		}
		form.AddButton("OK", func() {
			vals := make([]string, len(fields))
			for i, d := range fields {
				switch it := form.GetFormItem(i).(type) {
				case *tview.DropDown:
					_, vals[i] = it.GetCurrentOption()
				case *tview.InputField:
					vals[i] = it.GetText()
					if !d.Secret {
						vals[i] = strings.TrimSpace(vals[i])
					}
				}
				if d.Check != nil {
					if err := d.Check(vals[i]); err != nil {
						msg.SetText("Not accepted: " + ui.Clean(d.Label) + ": " + ui.Clean(err.Error()))
						form.SetFocus(i)
						f.app.SetFocus(form)
						return
					}
				}
			}
			answer(vals)
		})
		form.AddButton("Cancel", func() { answer(nil) })
		form.SetCancelFunc(func() { answer(nil) })
		titled(form.Box, title)
		return tview.NewFlex().SetDirection(tview.FlexRow).AddItem(form, 0, 1, true).AddItem(msg, 6, 0, false)
	})
	return out, out != nil
}

type answer struct {
	typed string
	ok    bool
}

// Confirm implements ui.Frontend.
func (f *Frontend) Confirm(d ui.Document, action, phrase string) (string, bool) {
	a := present(f, "Up/Down scroll the plan   Tab switch button   Enter choose   Esc cancel", func(reply func(answer)) tview.Primitive {
		t := f.view(d, true)
		form := tview.NewForm()
		f.styleForm(form)
		height := 3
		if phrase != "" {
			form.AddInputField("Type \""+phrase+"\" ", "", 0, nil, nil)
			height = 5
		}
		form.AddButton("Cancel", func() { reply(answer{}) })
		form.AddButton(action, func() {
			typed := ""
			if phrase != "" {
				typed = form.GetFormItem(0).(*tview.InputField).GetText()
				if typed != phrase {
					f.footer.SetText(" The text does not match; nothing was done")
					return
				}
			}
			reply(answer{typed, true})
		})
		form.SetCancelFunc(func() { reply(answer{}) })
		form.SetInputCapture(func(e *tcell.EventKey) *tcell.EventKey {
			switch e.Key() {
			case tcell.KeyUp, tcell.KeyDown, tcell.KeyPgUp, tcell.KeyPgDn:
				t.InputHandler()(e, nil)
				return nil
			}
			return e
		})
		return tview.NewFlex().SetDirection(tview.FlexRow).AddItem(t, 0, 1, false).AddItem(form, height, 0, true)
	})
	return a.typed, a.ok
}

// Busy implements ui.Frontend.
func (f *Frontend) Busy(text string, run func()) {
	f.update(func() {
		t := tview.NewTextView().SetText("\n" + ui.Clean(text) + " ...").SetTextAlign(tview.AlignCenter)
		t.SetBorder(true)
		f.set(t, "Please wait")
	})
	run()
}

// Suspend implements ui.Frontend. It blocks the drawing goroutine, so nothing
// is drawn over the other program, and redraws afterwards.
func (f *Frontend) Suspend(run func()) {
	f.update(func() {
		if !f.app.Suspend(run) {
			run() // the screen is already gone, so the terminal is free
		}
	})
}
