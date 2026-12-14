package archive

import (
	"regexp"
	"slices"
	"strings"

	"github.com/germanloera/dast/internal/backup"
	"github.com/germanloera/dast/internal/logging"
)

// What follows a name: a value on the same line, or in YAML also below it. What
// a script asks another program for, $(...), is none.
const value = `["']?\s*(?:=[ \t]*|:\s*)["']?(?:[^\s"'#$]|\$[^\s(])`

// hidden finds contents that nobody should read by accident. It cannot know
// every secret, so it is better to leave out one file too many.
var hidden = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(?:` + logging.SecretNames + `|credentials?)` + value),
	regexp.MustCompile(`(?im)(?:^|[^a-z0-9])(?:pass|passcode|pwd)` + value),
	// APT writes Password "x", and programs get --password x.
	regexp.MustCompile(`(?i)` + logging.SecretNames + `[ \t]+["'][^"'$]`),
	regexp.MustCompile(`(?i)\s["']?--?[\w-]*(?:` + logging.SecretNames + `|pass)["',\s]+[^\s"',]`),
	regexp.MustCompile(`(?i)\b(?:requirepass|bindpw)["',\s]+[^\s"',]`),
	// env = X_TOKEN,value of Hyprland
	regexp.MustCompile(`(?im)^\s*envd?\s*=\s*\w*` + logging.SecretNames + `\s*,\s*\S`),
	// logins to registries
	regexp.MustCompile(`(?im)(?:^|[^\w-])auth["']?[ \t]*[:=][ \t]*(?:["'][^"'\s]{8,}["']|[a-z0-9+/]{8,}={0,2}(?:[\s,}]|$))`),
	regexp.MustCompile(`://[^/\s:@"']*:[^@/\s"']+@`),
	// hashes of passwords; Compose doubles the dollar sign
	regexp.MustCompile(`(?i)\$(?:\$)?(?:1|2[abxy]?|5|6|7|y|gy|md5|sha1|apr1|scrypt|argon2\w*)\$[./a-z0-9,=$+-]{8,}`),
	logging.KnownTokens,
}

var keyBlock = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`)

// In these files a key is usual.
var keyFiles = []string{"/etc/netplan/*", "/etc/systemd/network/**", "/etc/NetworkManager/system-connections/*", "/etc/wpa_supplicant/*", "/etc/network/interfaces", "/etc/network/interfaces.d/*"}

// keyed finds sections of Wi-Fi, WireGuard and the like, whether or not a key
// is recognised in them, and names that mean something else in other files.
var keyed = []*regexp.Regexp{
	regexp.MustCompile(`(?im)^\s*\[\s*(?:wi-?fi|802-11|802-1x|wireguard|macsec|vpn)`),
	regexp.MustCompile(`(?i)\b(?:kind|type|mode)["']?\s*[=:]\s*["']?(?:wireguard|macsec|wifi|vpn)`),
	regexp.MustCompile(`(?i)\b(?:wifis|access-points|auth)["']?\s*:`),
	regexp.MustCompile(`(?im)^\s*network\s*=\s*\{`),
	regexp.MustCompile(`(?im)^\s*(?:wpa|wireless)-\w`),
	regexp.MustCompile(`(?i)(?:pin|puk|keys?|cak|shared|private)[0-9]?` + value),
	regexp.MustCompile(`(?m)^\s*[A-Za-z0-9+/]{43}=\s*$`), // a key alone in its file
}

// noPasswd are words of sudo rules that only look like a password.
var noPasswd = regexp.MustCompile(`\b(?:NO)?PASSWD\s*:`)

// recognised looks for secrets in a text. Comments do not count. A line with //
// is none: in fstab it names a share.
func recognised(s string, rules ...*regexp.Regexp) bool {
	if keyBlock.MatchString(s) {
		return true
	}
	l := slices.DeleteFunc(strings.Split(s, "\n"), func(l string) bool {
		l = strings.TrimSpace(l)
		return strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";")
	})
	s = strings.Join(l, "\n")
	return slices.ContainsFunc(append(rules, hidden...), func(r *regexp.Regexp) bool { return r.MatchString(s) })
}

func (a *Area) isSecret(p string, b []byte) bool {
	if anyOf(a.secret, p) {
		return true
	}
	if anyOf(keyFiles, p) {
		return recognised(string(b), keyed...)
	}
	if backup.Sensitive(p) { // known by name
		return true
	}
	s := string(b)
	if strings.HasPrefix(p, "/etc/sudoers") {
		s = noPasswd.ReplaceAllString(s, "")
	}
	return recognised(s)
}
