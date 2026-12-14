package archive

import (
	"bytes"
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/germanloera/dast/internal/operation"
)

const pass = "correct horse battery"

func TestEncryption(t *testing.T) {
	for _, n := range []int{0, 1, ageChunk - 1, ageChunk, ageChunk + 1, 2 * ageChunk} {
		plain := bytes.Repeat([]byte{7}, n)
		b, err := encryptWork(plain, pass, 4)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := decrypt(b, pass); err != nil || !bytes.Equal(got, plain) {
			t.Errorf("%d bytes: %v", n, err)
		}
		if _, err := decrypt(b, pass+"x"); err != errPassphrase {
			t.Errorf("%d bytes: a wrong passphrase gives %v", n, err)
		}
		for i := 0; i < len(b); i += 1 + len(b)/60 {
			x := slices.Clone(b)
			x[i] ^= 1
			if _, err := decrypt(x, pass); err == nil {
				t.Errorf("%d bytes: a change in byte %d was not noticed", n, i)
			}
		}
		for _, cut := range []int{1, 16, 17, len(b) - 10, ageChunk + 16} {
			if cut < len(b) {
				if _, err := decrypt(b[:len(b)-cut], pass); err == nil {
					t.Errorf("%d bytes: a file without its last %d bytes was accepted", n, cut)
				}
			}
		}
		if _, err := decrypt(append(slices.Clone(b), 0), pass); err == nil {
			t.Error("something behind the end was accepted")
		}
	}
	b, _ := encryptWork(nil, pass, 4)
	if _, err := decrypt(bytes.Replace(b, []byte(" 4\n"), []byte(" 40\n"), 1), pass); err == nil || !strings.Contains(err.Error(), "memory") {
		t.Error(err)
	}
	if _, err := decrypt([]byte(ageIntro+"-> X25519 abc\nabc\n--- abc\n"), pass); err == nil {
		t.Error("a key was accepted")
	}
}

func TestMove(t *testing.T) {
	env := system(t)
	here := env.FS.Host("/home/ann")
	id := saved(t, env, true, "ssh")
	harmless := saved(t, env, false, "ssh")
	try := func(op operation.Operation) error {
		_, err := operation.Prepare(context.Background(), env, op)
		return err
	}
	for _, p := range []ExportParams{{ID: id, To: "/home/ann/x.tar.gz"}, {ID: id, To: "/home/ann/x.tar.gz.age", Passphrase: "short"}, {ID: id, To: "/home/ann/x.tar.gz", Passphrase: pass},
		{ID: id, To: "/home/ann/../x.tar.gz.age", Passphrase: pass}, {ID: id, To: "/missing/x.tar.gz.age", Passphrase: pass}, {ID: harmless, To: env.Backups.Dir + "/x.tar.gz"}, {ID: "../x", To: "/home/ann/x.tar.gz"}} {
		if err := try(&export{p: p}); err == nil {
			t.Errorf("accepted: %+v", p)
		}
	}
	if _, o := do(t, env, &export{p: ExportParams{ID: id, To: "/home/ann/x.tar.gz.age", Passphrase: pass}}, ""); o.Status != operation.Done {
		t.Fatalf("%+v", o)
	}
	if p, o := do(t, env, &export{p: ExportParams{ID: harmless, To: "/home/ann/y.tar.gz"}}, ""); o.Status != operation.Done || !strings.Contains(p.Warnings[0], "cannot recognise every one") || !strings.Contains(p.Warnings[0], "passphrase") {
		t.Fatalf("%+v %q", o, p.Warnings)
	}
	if st, err := os.Stat(here + "/x.tar.gz.age"); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", st, err)
	}
	if b, _ := os.ReadFile(here + "/x.tar.gz.age"); bytes.Contains(b, []byte(secret)) {
		t.Error("not encrypted")
	}
	// Nothing is replaced, also not through a link.
	os.Symlink(here+"/new", here+"/z.tar.gz")
	for _, to := range []string{"/home/ann/y.tar.gz", "/home/ann/z.tar.gz"} {
		if err := try(&export{p: ExportParams{ID: harmless, To: to}}); err == nil {
			t.Errorf("%s would be replaced", to)
		}
	}

	if p, err := operation.Prepare(context.Background(), env, &imported{p: ImportParams{Path: "/home/ann/y.tar.gz"}}); err != nil || !p.Nothing {
		t.Errorf("%+v %v", p, err)
	}
	do(t, env, &remove{p: DeleteParams{IDs: []string{id, harmless}}}, "DELETE 2 BACKUPS")
	for _, p := range []ImportParams{{Path: "/home/ann/x.tar.gz.age"}, {Path: "/home/ann/x.tar.gz.age", Passphrase: "a wrong passphrase"}, {Path: "/home/ann"}, {Path: "/home/ann/z.tar.gz"}, {Path: "/etc/hosts"}, {Path: "x"}} {
		if err := try(&imported{p: p}); err == nil {
			t.Errorf("accepted: %+v", p)
		}
	}
	for _, p := range []ImportParams{{Path: "/home/ann/x.tar.gz.age", Passphrase: pass}, {Path: "/home/ann/y.tar.gz"}} {
		plan, o := do(t, env, &imported{p: p}, "")
		if o.Status != operation.Done || !strings.Contains(strings.Join(plan.Warnings, " "), "not who made it") {
			t.Errorf("%+v", o)
		}
	}
	if l, _ := List(env); len(l) != 2 || l[0].Damaged+l[1].Damaged != "" {
		t.Errorf("%+v", l)
	}
	if (&export{p: ExportParams{Passphrase: pass}}).ForTrial().(ExportParams).Passphrase != "" {
		t.Error("the passphrase is kept")
	}
}
