package app

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/transfer"
	"github.com/germanloera/dast/internal/ui"
)

// files is what the browser needs to see of a computer.
type files interface {
	Home() string
	Stat(context.Context, string) (transfer.Info, error)
	List(context.Context, string) ([]transfer.Info, error)
}

// browse walks through the directories of a computer. With pick, entries are
// marked and returned. Without, one directory is chosen, which may be new.
func (a *App) browse(title string, side files, pick bool) ([]string, bool) {
	dir, marked, hidden := side.Home(), map[string]bool{}, false
	var l []transfer.Info
	read := func(d string) bool {
		x, ok := online(a, "Reading "+d, func(ctx context.Context) ([]transfer.Info, error) { return side.List(ctx, d) })
		if ok {
			l, dir = x, d
			// Directories first, also those behind links.
			slices.SortFunc(l, func(x, y transfer.Info) int {
				if x.Mode.IsDir() != y.Mode.IsDir() {
					if x.Mode.IsDir() {
						return -1
					}
					return 1
				}
				return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
			})
		}
		return ok
	}
	if !read(dir) && (dir == "/" || !read("/")) {
		return nil, false
	}
	actions := []ui.Action{{Key: 'd', Label: "Done"}, {Key: 'g', Label: "Go to path"}, {Key: 'h', Label: "Hidden files"}}
	if !pick {
		actions[0].Label = "Choose this directory"
	}
	for {
		items, paths := []ui.Item{{Label: "..", Detail: "one up"}}, []transfer.Info{{}}
		for _, i := range l {
			if strings.HasPrefix(i.Name, ".") && !hidden {
				continue
			}
			it := ui.Item{Label: i.Name, Detail: fmt.Sprintf("%-10s %s", ui.Bytes(uint64(i.Size)), i.Time.Local().Format("2006-01-02 15:04"))}
			switch {
			case i.Mode.IsDir():
				it.Label += "/"
				it.Detail = fmt.Sprintf("%-10s %s", "", i.Time.Local().Format("2006-01-02 15:04"))
			case i.Mode&^0o777 != 0 && !i.Mode.IsRegular():
				it.Detail = "link or special file"
			}
			items, paths = append(items, it), append(paths, i)
		}
		intro, marks := dir, []bool(nil)
		if pick {
			marks = make([]bool, len(items))
			elsewhere := len(marked)
			for n := range marks {
				if marks[n] = n > 0 && marked[path.Join(dir, paths[n].Name)]; marks[n] {
					elsewhere--
				}
			}
			if elsewhere > 0 {
				intro += fmt.Sprintf("   (%d marked in other places)", elsewhere)
			}
		}
		key, n := a.UI.Pick(title, intro, items, marks, actions)
		for k, on := range marks {
			if k > 0 { // ".." cannot be marked
				p := path.Join(dir, paths[k].Name)
				if delete(marked, p); on {
					marked[p] = true
				}
			}
		}
		switch {
		case key == 'h':
			hidden = !hidden
		case key == 'g':
			v, ok := a.UI.Form("Go to path", "", []ui.Field{{Label: "Path", Value: dir, Help: "absolute, or below the home directory"}})
			if !ok {
				continue
			}
			p, err := transfer.Resolve(side.Home(), v[0])
			if err != nil {
				a.message("Not accepted", err.Error())
				continue
			}
			st, err := stat(a, side, p)
			switch {
			case err == nil && st.Mode.IsDir():
				read(p)
			case pick && err == nil:
				marked[p] = true
				read(path.Dir(p))
			case err == nil:
				a.message("Not accepted", p+" is not a directory.")
			case pick:
				a.message("Not found", p+": "+err.Error())
			default:
				// The plan says that it will be created.
				return []string{p}, true
			}
		case key == 'd' && !pick:
			return []string{dir}, true
		case key == 'd':
			if len(marked) == 0 {
				a.message("Nothing is marked", "Mark files or directories first.")
				continue
			}
			return slices.Sorted(maps.Keys(marked)), true
		case n < 0:
			return nil, false
		case n == 0:
			read(path.Dir(dir))
		default:
			p := path.Join(dir, paths[n].Name)
			if paths[n].Mode.IsRegular() {
				if pick {
					if marked[p] {
						delete(marked, p)
					} else {
						marked[p] = true
					}
				}
				continue
			}
			if st, err := stat(a, side, p); err == nil && st.Mode.IsDir() {
				read(p)
			} else if err != nil {
				a.message("Not possible", p+": "+err.Error())
			}
		}
	}
}

func stat(a *App, side files, p string) (st transfer.Info, err error) {
	a.UI.Busy("Reading "+p, func() {
		ctx, cancel := context.WithTimeout(context.Background(), remoteTimeout)
		defer cancel()
		st, err = side.Stat(ctx, p)
	})
	return st, err
}

func duration(d time.Duration) string { return d.Round(time.Second).String() }
