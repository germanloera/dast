package app

import "github.com/germanloera/dast/internal/ui"

// Security lists the modules of the security menu in order.
var Security []Module

func init() {
	Security = []Module{
		{"Root Account", (*App).rootAccount},
		{"SSH Server", (*App).sshServer},
		{"SSH Keys", (*App).keys},
		{"Servers", (*App).servers},
		{"Brute Force Protection", (*App).guard},
	}
}

func (a *App) security() {
	for {
		items := make([]ui.Item, len(Security))
		for i, m := range Security {
			items[i].Label = m.Label
		}
		n, ok := a.UI.Menu("Security & SSH", "", items, "Back")
		if !ok {
			return
		}
		Security[n].Run(a)
	}
}
