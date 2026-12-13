package transfer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/germanloera/dast/internal/remote"
)

// shell runs DAST's own scripts on a server.
type shell struct {
	c      *remote.Client
	works  bool
	hashes bool // sha256sum is there
	uid    int  // -1 if not known
}

// UID implements Side.
func (s shell) UID() int { return s.uid }

// sum of "abc", from the standard
const abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

func probeShell(ctx context.Context, c *remote.Client) shell {
	s := shell{c: c, uid: -1}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := c.Run(ctx, "echo dast-shell; id -u; printf abc | sha256sum 2>/dev/null || true", nil)
	if err == nil {
		if l := strings.Split(out, "\n"); len(l) >= 3 && l[0] == "dast-shell" {
			s.works, s.hashes = true, strings.HasPrefix(l[2], abc)
			if n, err := strconv.Atoi(l[1]); err == nil {
				s.uid = n
			}
		}
	}
	return s
}

// assign sets the variables a and b in a script. Every byte is written as a
// number, so no name can be taken for a command by any login shell.
func assign(args []string) string {
	var b strings.Builder
	b.WriteString("LC_ALL=C; export LC_ALL; ")
	for i, a := range args {
		v := string(rune('a' + i))
		b.WriteString(v + `=$(printf %b "`)
		for k := 0; k < len(a); k++ {
			fmt.Fprintf(&b, `\0%03o`, a[k])
		}
		// The x keeps line breaks at the end of a name.
		b.WriteString(`x"); ` + v + `=${` + v + `%x}; `)
	}
	return b.String()
}

func (s shell) run(ctx context.Context, script string, args ...string) (string, error) {
	return s.c.Run(ctx, assign(args)+script, nil)
}

func (s shell) hash(ctx context.Context, p string) (string, error) {
	out, err := s.run(ctx, `exec sha256sum < "$a"`, p)
	if err != nil {
		return "", err
	}
	h, _, _ := strings.Cut(out, " ")
	if b, err := hex.DecodeString(h); err != nil || len(b) != sha256.Size {
		return "", errors.New("the server sent an invalid checksum")
	}
	return strings.ToLower(h), nil
}

func (s shell) denied(ctx context.Context, paths []string, write bool) []string {
	if !s.works || len(paths) == 0 {
		return nil
	}
	var in bytes.Buffer
	for _, p := range paths {
		if !strings.Contains(p, "\n") {
			in.WriteString(p + "\n")
		}
	}
	test := `[ -r "$f" ]`
	if write {
		test = `[ -w "$f" ] && [ -x "$f" ]`
	}
	out, err := s.c.Run(ctx, `while IFS= read -r f; do { `+test+`; } || printf "%s\n" "$f"; done`, in.Bytes())
	if err != nil {
		return nil
	}
	return strings.FieldsFunc(out, func(r rune) bool { return r == '\n' })
}

// SCP is a server without SFTP. Content travels with the SCP protocol, the
// rest is done by small scripts.
type SCP struct {
	shell
	home string
}

var _ Far = (*SCP)(nil)

// ErrNoShell reports that SCP cannot be used either.
var ErrNoShell = errors.New("this server runs no commands, so SCP is not possible")

// OpenSCP prepares copying with SCP.
func OpenSCP(ctx context.Context, c *remote.Client) (*SCP, error) {
	s := &SCP{shell: probeShell(ctx, c)}
	if !s.works {
		return nil, ErrNoShell
	}
	out, err := s.run(ctx, `command -v scp >/dev/null || { echo scp is not installed there >&2; exit 1; }; cd && pwd -P`)
	if err != nil {
		return nil, err
	}
	if s.home = strings.TrimSuffix(out, "\n"); !path.IsAbs(s.home) {
		return nil, errors.New("the server did not tell the home directory")
	}
	return s, nil
}

// Protocol implements Far.
func (s *SCP) Protocol() string { return "SCP" }

// Resumes implements Far.
func (s *SCP) Resumes() bool { return false }

// Home implements Side.
func (s *SCP) Home() string { return s.home }

// Alive implements Far.
func (s *SCP) Alive() bool { return s.c.Alive(10 * time.Second) }

// Close implements Far.
func (s *SCP) Close() error { return s.c.Close() }

// parseStat reads a line with mode in hexadecimal, size, date, owner, path.
func parseStat(l string) (Info, string, error) {
	f := strings.SplitN(l, " ", 5)
	if len(f) != 5 {
		return Info{}, "", errors.New("the server sent an unreadable list of files")
	}
	mode, e1 := strconv.ParseUint(f[0], 16, 32)
	size, e2 := strconv.ParseInt(f[1], 10, 64)
	date, e3 := strconv.ParseInt(f[2], 10, 64)
	uid, e4 := strconv.ParseInt(f[3], 10, 64)
	if err := errors.Join(e1, e2, e3, e4); err != nil || size < 0 {
		return Info{}, "", errors.New("the server sent an unreadable list of files")
	}
	return Info{Name: path.Base(f[4]), Size: size, Mode: unixMode(uint32(mode)), Time: time.Unix(date, 0), UID: int(uid)}, f[4], nil
}

func unixMode(m uint32) fs.FileMode {
	out := fs.FileMode(m & 0o777)
	switch m & unix.S_IFMT {
	case unix.S_IFDIR:
		out |= fs.ModeDir
	case unix.S_IFLNK:
		out |= fs.ModeSymlink
	case unix.S_IFIFO:
		out |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		out |= fs.ModeSocket
	case unix.S_IFBLK:
		out |= fs.ModeDevice
	case unix.S_IFCHR:
		out |= fs.ModeDevice | fs.ModeCharDevice
	}
	return out
}

func (s *SCP) stat(ctx context.Context, p, follow string) (Info, error) {
	out, err := s.run(ctx, `if [ -e "$a" ] || [ -L "$a" ]; then exec stat `+follow+` -c "%f %s %Y %u %n" "$a"; else echo none; fi`, p)
	if err != nil {
		return Info{}, err
	}
	if out == "none\n" {
		return Info{}, &fs.PathError{Op: "stat", Path: p, Err: fs.ErrNotExist}
	}
	i, _, err := parseStat(strings.TrimSuffix(out, "\n"))
	return i, err
}

// Stat implements Side.
func (s *SCP) Stat(ctx context.Context, p string) (Info, error) { return s.stat(ctx, p, "-L") }

// Lstat implements Side.
func (s *SCP) Lstat(ctx context.Context, p string) (Info, error) { return s.stat(ctx, p, "") }

// List implements Side.
func (s *SCP) List(ctx context.Context, dir string) ([]Info, error) {
	d := strings.TrimSuffix(dir, "/") + "/"
	out, err := s.run(ctx, `exec find "$a" -mindepth 1 -maxdepth 1 -exec stat -c "%f %s %Y %u %n" {} +`, d)
	if err != nil {
		return nil, err
	}
	var l []Info
	for line := range strings.Lines(out) {
		i, p, err := parseStat(strings.TrimSuffix(line, "\n"))
		if err != nil {
			return nil, fmt.Errorf("%w; a name with a line break cannot be copied with SCP", err)
		}
		n, ok := strings.CutPrefix(p, d)
		if !ok || checkName(n) != nil {
			return nil, checkName(p)
		}
		i.Name = n
		l = append(l, i)
	}
	return l, nil
}

// Real implements Side.
func (s *SCP) Real(ctx context.Context, p string) (string, error) {
	out, err := s.run(ctx, `exec readlink -f "$a"`, p)
	if out = strings.TrimSuffix(out, "\n"); err == nil && !path.IsAbs(out) {
		err = errors.New("the server sent an invalid path")
	}
	return out, err
}

func (s *SCP) do(ctx context.Context, script string, args ...string) error {
	_, err := s.run(ctx, script, args...)
	return err
}

func octal(m fs.FileMode) string { return fmt.Sprintf("%04o", m.Perm()) }

// Mkdir implements Side.
func (s *SCP) Mkdir(ctx context.Context, p string, mode fs.FileMode) error {
	return s.do(ctx, `exec mkdir -m `+octal(mode)+` "$a"`, p)
}

// Chmod implements Side.
func (s *SCP) Chmod(ctx context.Context, p string, mode fs.FileMode) error {
	return s.do(ctx, `exec chmod `+octal(mode)+` "$a"`, p)
}

// Chtimes implements Side.
func (s *SCP) Chtimes(ctx context.Context, p string, t time.Time) error {
	return s.do(ctx, `exec touch -d @`+strconv.FormatInt(t.Unix(), 10)+` "$a"`, p)
}

// Remove implements Side.
func (s *SCP) Remove(ctx context.Context, p string) error { return s.do(ctx, `exec rm -f "$a"`, p) }

const taken = "dast: name taken"

// Place implements Side.
func (s *SCP) Place(ctx context.Context, part, target string, replace bool, old string) error {
	script := `if [ -d "$b" ]; then echo a directory has this name >&2; exit 1; fi; `
	args := []string{part, target}
	switch {
	case !replace:
		// ln refuses to replace. Without hard links, look first.
		script += `if [ -e "$b" ] || [ -L "$b" ]; then echo ` + taken + ` >&2; exit 1; fi; ` +
			`if ln "$a" "$b" 2>/dev/null; then exec rm -f "$a"; fi; ` +
			`if [ -e "$b" ] || [ -L "$b" ]; then echo ` + taken + ` >&2; exit 1; fi; exec mv -f "$a" "$b"`
	case old != "":
		args = append(args, old)
		script += `set -e; if [ -e "$c" ]; then echo the name for the old version is taken >&2; exit 1; fi; ` +
			`ln "$b" "$c" 2>/dev/null || cp -p "$b" "$c"; exec mv -f "$a" "$b"`
	default:
		script += `exec mv -f "$a" "$b"`
	}
	err := s.do(ctx, script, args...)
	if err != nil && strings.Contains(err.Error(), taken) {
		return ErrExists
	}
	return err
}

// Free implements Side.
func (s *SCP) Free(ctx context.Context, p string) (uint64, bool) {
	out, err := s.run(ctx, `df -Pk "$a" | tail -n 1`, p)
	// The name of the device comes first and may contain blanks.
	i := strings.LastIndex(out, "% ")
	if err != nil || i < 0 {
		return 0, false
	}
	f := strings.Fields(out[:i])
	if len(f) < 3 {
		return 0, false
	}
	n, err := strconv.ParseUint(f[len(f)-2], 10, 50)
	return n * 1024, err == nil
}

// Denied implements Side.
func (s *SCP) Denied(ctx context.Context, paths []string, write bool) []string {
	return s.denied(ctx, paths, write)
}

// Owned implements Side. SCP does not continue files.
func (s *SCP) Owned(context.Context, string) bool { return false }

// Hash implements Far.
func (s *SCP) Hash(ctx context.Context, p string) (string, error) {
	if s.hashes {
		return s.hash(ctx, p)
	}
	return readBack(ctx, s, p)
}

// readBack calculates a checksum here from what the server sends.
func readBack(ctx context.Context, f Far, p string) (string, error) {
	h := sha256.New()
	if err := f.Read(ctx, p, 0, &guarded{ctx: ctx, w: h, left: 1<<63 - 1}); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// scp is a running scp command on the server.
type scp struct {
	s    *ssh.Session
	in   io.WriteCloser
	out  *bufio.Reader
	errs note
	stop func() bool
}

// note keeps the beginning of the error output.
type note struct{ b []byte }

func (n *note) Write(p []byte) (int, error) {
	n.b = append(n.b, p[:min(len(p), 1000-len(n.b))]...)
	return len(p), nil
}

func (s *SCP) start(ctx context.Context, option, p string) (*scp, error) {
	ses, err := s.c.NewSession()
	if err != nil {
		return nil, err
	}
	x := &scp{s: ses}
	in, e1 := ses.StdinPipe()
	out, e2 := ses.StdoutPipe()
	if err := errors.Join(e1, e2); err != nil {
		ses.Close()
		return nil, err
	}
	x.in, x.out = in, bufio.NewReaderSize(out, 64<<10)
	ses.Stderr = &x.errs
	if err := ses.Start("/bin/sh -c '" + assign([]string{p}) + `umask 077; exec scp ` + option + ` "$a"'`); err != nil {
		ses.Close()
		return nil, err
	}
	x.stop = context.AfterFunc(ctx, func() { ses.Close() })
	return x, nil
}

func (x *scp) close() { x.stop(); x.s.Close() }

// answer reads the one byte that confirms a step.
func (x *scp) answer() error {
	b, err := x.out.ReadByte()
	if err != nil {
		return x.broken(err)
	}
	if b == 0 {
		return nil
	}
	return x.complaint(b)
}

func (x *scp) complaint(first byte) error {
	if first != 1 && first != 2 {
		return errors.New("the server does not speak SCP")
	}
	l, err := x.line()
	if err != nil {
		return err
	}
	return fmt.Errorf("the server reports: %s", strings.TrimPrefix(l, "scp: "))
}

func (x *scp) line() (string, error) {
	var b []byte
	for len(b) < 16<<10 {
		c, err := x.out.ReadByte()
		if err != nil {
			return "", x.broken(err)
		}
		if c == '\n' {
			return string(b), nil
		}
		b = append(b, c)
	}
	return "", errors.New("the server sent too much")
}

func (x *scp) broken(err error) error {
	if errors.Is(err, io.EOF) {
		_ = x.s.Wait() // the error output is complete then
		if m := strings.TrimSpace(string(x.errs.b)); m != "" {
			return fmt.Errorf("the server reports: %s", m)
		}
		return io.ErrUnexpectedEOF
	}
	return err
}

// Read implements Far.
func (s *SCP) Read(ctx context.Context, p string, off int64, w io.Writer) error {
	if off != 0 {
		return errors.New("internal error: SCP cannot continue a file")
	}
	x, err := s.start(ctx, "-f", p)
	if err != nil {
		return err
	}
	defer x.close()
	if _, err := x.in.Write([]byte{0}); err != nil {
		return x.broken(err)
	}
	c, err := x.out.ReadByte()
	if err != nil {
		return x.broken(err)
	}
	if c != 'C' {
		return x.complaint(c)
	}
	l, err := x.line()
	if err != nil {
		return err
	}
	f := strings.SplitN(l, " ", 3)
	if len(f) != 3 {
		return errors.New("the server does not speak SCP")
	}
	if f[2] != path.Base(p) {
		return fmt.Errorf("the server sent the file %q instead of %q", f[2], path.Base(p))
	}
	size, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil || size < 0 {
		return errors.New("the server sent an invalid size")
	}
	if _, err := x.in.Write([]byte{0}); err != nil {
		return x.broken(err)
	}
	if _, err := io.CopyN(w, x.out, size); err != nil {
		return x.broken(err)
	}
	if err := x.answer(); err != nil {
		return err
	}
	_, err = x.in.Write([]byte{0})
	x.in.Close()
	return err
}

// Write implements Far.
func (s *SCP) Write(ctx context.Context, p string, off, size int64, r io.Reader) error {
	if off != 0 {
		return errors.New("internal error: SCP cannot continue a file")
	}
	x, err := s.start(ctx, "-t", p)
	if err != nil {
		return err
	}
	defer x.close()
	if err := x.answer(); err != nil {
		return err
	}
	// The name is only used if the target is a directory, which it is not.
	if _, err := fmt.Fprintf(x.in, "C%s %d dast\n", octal(partMode), size); err != nil {
		return x.broken(err)
	}
	if err := x.answer(); err != nil {
		return err
	}
	if _, err := io.CopyN(x.in, r, size); err != nil {
		return err
	}
	if _, err := x.in.Write([]byte{0}); err != nil {
		return x.broken(err)
	}
	if err := x.answer(); err != nil {
		return err
	}
	x.in.Close()
	if err := x.s.Wait(); err != nil {
		return fmt.Errorf("the server reports: %s", strings.TrimSpace(string(x.errs.b)+" "+err.Error()))
	}
	return nil
}
