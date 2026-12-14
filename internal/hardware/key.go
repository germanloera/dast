package hardware

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/germanloera/dast/internal/execx"
	"github.com/germanloera/dast/internal/fsx"
	"github.com/germanloera/dast/internal/operation"
)

// Operations for the key that Secure Boot must know before it accepts modules
// that were built on this computer.
const (
	KeyViewID = "hardware.key.view"
	KeyID     = "hardware.key"
)

// States of the key.
const (
	KeyUnneeded = "unneeded" // Secure Boot is off
	KeyNoTools  = "no tools" // mokutil or dkms is missing
	KeyNew      = "new"      // not known to the firmware
	KeyAsked    = "asked"    // waits for the confirmation at the next start
	KeyKnown    = "known"
)

// KeyTools are the packages that KeyID needs.
var KeyTools = []string{"dkms", "mokutil"}

// dkms makes the key when it is needed for the first time.
const (
	keyFile   = "/var/lib/dkms/mok.pub"
	keySecret = "/var/lib/dkms/mok.key"
	// Ubuntu has a key of its own for this.
	ubuntuKey = "/var/lib/shim-signed/mok/MOK.der"
)

func keyOf(f fsx.FS) string {
	if f.Exists(ubuntuKey) {
		return ubuntuKey
	}
	return keyFile
}

// KeyState tells whether the firmware accepts modules built here.
func KeyState(ctx context.Context, run execx.Runner, f fsx.FS) (string, error) {
	if !SecureBoot(f) {
		return KeyUnneeded, nil
	}
	for _, t := range []string{"mokutil", "dkms"} {
		if _, err := run.Look(t); err != nil {
			return KeyNoTools, nil
		}
	}
	b, err := f.ReadFile(keyOf(f))
	if err != nil {
		return KeyNew, nil // not made yet
	}
	sum := sha1.Sum(b) // only to recognise it in the lists of mokutil
	mine := hex.EncodeToString(sum[:])
	for _, x := range []struct{ list, state string }{{"--list-enrolled", KeyKnown}, {"--list-new", KeyAsked}} {
		// Its exit status is above 0 if the list is empty.
		r, err := run.Run(ctx, execx.Cmd{Name: "mokutil", Args: []string{x.list}})
		if execx.IsMissing(err) {
			return "", err
		}
		if strings.Contains(strings.ReplaceAll(strings.ToLower(r.Stdout), ":", ""), mine) {
			return x.state, nil
		}
	}
	return KeyNew, nil
}

type keyView struct{ out string }

func (*keyView) ID() string                                             { return KeyViewID }
func (*keyView) Level() operation.Level                                 { return operation.ReadOnly }
func (*keyView) Validate(context.Context, *operation.Env) error         { return nil }
func (*keyView) Verify(context.Context, *operation.Env) error           { return nil }
func (*keyView) Rollback(context.Context, *operation.Env, string) error { return nil }
func (k *keyView) Result() any                                          { return k.out }
func (*keyView) Plan(context.Context, *operation.Env) (operation.Plan, error) {
	return operation.Plan{Summary: "Read the key for Secure Boot"}, nil
}
func (k *keyView) Apply(ctx context.Context, env *operation.Env) (err error) {
	k.out, err = KeyState(ctx, env.Run, env.FS)
	return
}

// KeyParams holds the password that is asked for on the blue screen.
type KeyParams struct {
	Password string `json:"password"`
}

type key struct{ p KeyParams }

// Digits are on the same keys of every keyboard, and the blue screen knows
// only the American one.
var keyPasswordRE = regexp.MustCompile(`^[0-9]{8,16}$`)

func (*key) ID() string             { return KeyID }
func (*key) Level() operation.Level { return operation.Reversible }

func (k *key) Validate(ctx context.Context, env *operation.Env) error {
	if !keyPasswordRE.MatchString(k.p.Password) {
		return errors.New("the password for the blue screen must have 8 to 16 digits")
	}
	if FromAfar(env.FS) {
		return errors.New("you are connected from another computer. The key must be confirmed at the screen and keyboard of this one while it starts, so prepare it there")
	}
	s, err := KeyState(ctx, env.Run, env.FS)
	switch {
	case err != nil:
		return err
	case s == KeyUnneeded:
		return errors.New("Secure Boot is off, so no key is needed")
	case s == KeyNoTools:
		return fmt.Errorf("first install %s", strings.Join(KeyTools, " and "))
	}
	return nil
}

func (k *key) Plan(ctx context.Context, env *operation.Env) (operation.Plan, error) {
	p := operation.Plan{Summary: "Ask the firmware to accept modules that are built on this computer"}
	s, err := KeyState(ctx, env.Run, env.FS)
	if err != nil {
		return p, err
	}
	p.Nothing = s == KeyKnown || s == KeyAsked
	file := keyOf(env.FS)
	if !env.FS.Exists(file) {
		p.Files = []operation.FileChange{{Path: keyFile, Action: "create"}, {Path: keySecret, Action: "create"}}
	}
	p.Changes = []operation.Change{{Subject: "key of this computer", Action: "request", Detail: file}}
	p.Commands = []string{"mokutil --import " + file}
	p.Warnings = []string{
		"at the next start a blue screen appears for ten seconds. Press a key, choose \"Enroll MOK\", \"Continue\", \"Yes\", type the password and choose \"Reboot\". If you miss it, nothing changes and the request is gone",
		"whoever becomes administrator of this computer can then also build modules that Secure Boot accepts"}
	p.Undo = "the request is withdrawn"
	p.State = s
	return p, nil
}

func (k *key) Apply(ctx context.Context, env *operation.Env) error {
	file := keyOf(env.FS)
	if !env.FS.Exists(file) {
		if _, err := env.Run.Run(ctx, execx.Cmd{Name: "dkms", Args: []string{"generate_mok"}, Timeout: time.Minute}); err != nil {
			return err
		}
		if !env.FS.Exists(file) {
			return errors.New("dkms did not make a key")
		}
	}
	_, err := env.Run.Run(ctx, execx.Cmd{Name: "mokutil", Args: []string{"--import", file}, Stdin: []byte(k.p.Password + "\n" + k.p.Password + "\n"), Timeout: time.Minute})
	return err
}

func (k *key) Verify(ctx context.Context, env *operation.Env) error {
	s, err := KeyState(ctx, env.Run, env.FS)
	if err == nil && s != KeyAsked {
		err = errors.New("the firmware did not note the request")
	}
	return err
}

func (k *key) Rollback(ctx context.Context, env *operation.Env, ref string) error {
	var errs []error
	if s, err := KeyState(ctx, env.Run, env.FS); err != nil || s == KeyAsked {
		_, err = env.Run.Run(ctx, execx.Cmd{Name: "mokutil", Args: []string{"--revoke-import"}, Timeout: time.Minute})
		errs = append(errs, err)
	}
	if ref != "" {
		_, err := env.Backups.Restore(ref)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// VerifyUndo implements operation.UndoVerifier.
func (k *key) VerifyUndo(ctx context.Context, env *operation.Env) error {
	s, err := KeyState(ctx, env.Run, env.FS)
	if err == nil && s == KeyAsked {
		err = errors.New("the request is still there")
	}
	return err
}

// FromAfar reports whether this program was started through SSH, also behind
// sudo, which hides that from the environment.
func FromAfar(f fsx.FS) bool {
	pid := "self"
	for range 64 {
		// The name is in brackets and may contain anything.
		s := f.ReadString("/proc/" + pid + "/stat")
		i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if i < 0 || j < i {
			return false
		}
		if strings.HasPrefix(s[i+1:j], "sshd") {
			return true
		}
		x := strings.Fields(s[j+1:])
		if len(x) < 2 || x[1] == "0" {
			return false
		}
		pid = x[1]
	}
	return false
}
