package remote

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/germanloera/dast/internal/sshkeys"
)

// Scripts that run on the server. They work with any POSIX shell.
const (
	readScript = `cd && if [ -f .ssh/authorized_keys ]; then cat .ssh/authorized_keys; fi`
	// New files are private. Of existing ones, only write access for others is
	// taken away, because sshd ignores the keys otherwise.
	addScript = `umask 077; set -e; cd; f=.ssh/authorized_keys; mkdir -p .ssh; line=$(cat); [ -n "$line" ]; ` +
		`if [ -s $f ] && [ -n "$(tail -c 1 $f)" ]; then echo >> $f; fi; printf "%s\n" "$line" >> $f; chmod go-w .ssh $f; ` +
		`if command -v restorecon >/dev/null 2>&1; then restorecon -F .ssh $f >/dev/null 2>&1 || true; fi`
)

// replaceScript exchanges the file only if it arrived completely and the old
// one is still as it was read. The old version stays next to it.
func replaceScript(old, size int) string {
	return `umask 077; set -e; cd; f=.ssh/authorized_keys; t=.ssh/dast-new; trap "rm -f $t" EXIT; cat > $t; ` +
		`[ $(wc -c < $t) -eq ` + strconv.Itoa(size) + ` ] || { echo transfer incomplete >&2; exit 1; }; ` +
		`[ $(wc -c < $f) -eq ` + strconv.Itoa(old) + ` ] || { echo the file was changed meanwhile >&2; exit 1; }; ` +
		`cp -p $f $f` + sshkeys.BackupSuffix + `; cat $t > $f`
}

// Keys lists the keys that may log in as the user on the server.
func (c *Client) Keys(ctx context.Context) ([]sshkeys.Entry, error) {
	text, err := c.Run(ctx, readScript, nil)
	return sshkeys.Entries(text), err
}

// Installed is the result of Install.
type Installed struct {
	Already bool
	Limited bool // the key was there, but with options that restrict it
}

// Install adds a public key unless it is there, and checks the result.
// Existing lines are never touched.
func (c *Client) Install(ctx context.Context, line string) (Installed, error) {
	var r Installed
	k, comment, err := sshkeys.ParsePublic(line)
	if err != nil {
		return r, err
	}
	find := func() (*sshkeys.Entry, error) {
		l, err := c.Keys(ctx)
		if err != nil {
			return nil, err
		}
		if i := slices.IndexFunc(l, func(e sshkeys.Entry) bool { return e.Fingerprint == ssh.FingerprintSHA256(k) }); i >= 0 {
			return &l[i], nil
		}
		return nil, nil
	}
	e, err := find()
	if err != nil {
		return r, err
	}
	if e != nil {
		return Installed{Already: true, Limited: len(e.Options) > 0}, nil
	}
	if _, err := c.Run(ctx, addScript, []byte(sshkeys.Line(k, comment)+"\n")); err != nil {
		return r, err
	}
	if e, err = find(); err != nil {
		return r, err
	}
	if e == nil {
		return r, errors.New("the key was sent, but it is not in the file on the server")
	}
	return r, nil
}

// Uninstall removes a key from the server. The key that this connection uses
// cannot be removed, because that could be the only way back in.
func (c *Client) Uninstall(ctx context.Context, fingerprint string) error {
	if fingerprint == c.KeyInUse {
		return errors.New("this connection uses that key. Log in with another key or a password to remove it")
	}
	old, err := c.Run(ctx, readScript, nil)
	if err != nil {
		return err
	}
	text, n := sshkeys.Without(old, fingerprint)
	if n == 0 {
		return errors.New("this key is no longer on the server")
	}
	if _, err := c.Run(ctx, replaceScript(len(old), len(text)), []byte(text)); err != nil {
		return err
	}
	now, err := c.Run(ctx, readScript, nil)
	if err == nil && now != text {
		err = fmt.Errorf("the file on the server is not as expected; its previous version is .ssh/authorized_keys%s", sshkeys.BackupSuffix)
	}
	return err
}

// Try proves that a key alone opens the server, with a connection of its own.
func (h Hosts) Try(ctx context.Context, s Server, signer ssh.Signer) error {
	c, err := h.Connect(ctx, s, Auth{Signer: signer})
	if err != nil {
		return err
	}
	defer c.Close()
	out, err := c.Run(ctx, "echo dast-ok", nil)
	if err == nil && strings.TrimSpace(out) != "dast-ok" {
		err = errors.New("the login works, but commands do not run as expected")
	}
	return err
}
