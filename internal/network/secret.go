package network

import (
	"fmt"
	"regexp"
	"strings"
)

// Network files can hold passwords for Wi-Fi and company networks. DAST does
// not copy these anywhere: not into backups, not into the record of a change
// that waits for confirmation, and not into logs or command lines.

var (
	secretKey = regexp.MustCompile(`^(psk|pin|wep-key\d|private-key|preshared-key|.*password(-raw)?)$`)
	// secretLine finds passwords in the files of Netplan and ifupdown.
	secretLine = regexp.MustCompile(`(?mi)^\s*(["']?(password|client-key-password|auth-key|private|shared)["']?\s*:|wpa-(psk|password|private-key-passwd2?)\s|wireless-key\d?\s|wpa-wep-key\d\s)`)
)

// masked stands for a password in text that DAST keeps.
const masked = "#dast-hidden#"

// hide replaces the passwords of a NetworkManager profile and tells whether
// there were any.
func hide(text string) (string, bool) {
	found := false
	out := eachSecret(text, func(_, line string) string {
		found = true
		k, _, _ := strings.Cut(line, "=")
		return k + "=" + masked
	})
	return out, found
}

// eachSecret calls f for the lines with passwords and takes its answer.
func eachSecret(text string, f func(id, line string) string) string {
	lines, section := strings.Split(text, "\n"), ""
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = t[1 : len(t)-1]
			continue
		}
		k, _, ok := strings.Cut(t, "=")
		if k = strings.TrimSpace(k); ok && !strings.HasPrefix(k, "#") && (secretKey.MatchString(k) || section == "vpn-secrets") {
			lines[i] = f(section+"/"+k, l)
		}
	}
	return strings.Join(lines, "\n")
}

// reveal puts the passwords of the current file back into the hidden text.
func reveal(hidden, current string) (string, error) {
	have := map[string]string{}
	eachSecret(current, func(id, line string) string { have[id] = line; return line })
	var err error
	out := eachSecret(hidden, func(id, line string) string {
		if !strings.HasSuffix(line, masked) {
			return line
		}
		l, ok := have[id]
		if !ok {
			err = fmt.Errorf("the password of %s is missing in the current file", id)
		}
		return l
	})
	return out, err
}

// escape writes a value the way NetworkManager's files need it.
func escape(s string) string {
	return strings.NewReplacer(`\`, `\\`, " ", `\s`, "\t", `\t`).Replace(s)
}
