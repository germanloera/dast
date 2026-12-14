package app

import "github.com/germanloera/dast/internal/ui"

// Security lists the modules of the security menu in order.
var Security []Module

func init() {
	Security = []Module{
		{1, "Root Account", (*App).rootAccount},
		{2, "SSH Server", (*App).sshServer},
		{3, "SSH Keys", (*App).keys},
		{4, "Servers", (*App).servers},
		{5, "Brute Force Protection", (*App).guard},
	}
}

func (a *App) security() {
	for {
		items := make([]ui.Item, len(Security))
		for i, m := range Security {
			items[i].Label, items[i].Number = m.Label, m.Number
		}
		n, ok := a.UI.Menu("Security & SSH", "", items, "Back")
		if !ok {
			return
		}
		Security[n].Run(a)
	}
}
