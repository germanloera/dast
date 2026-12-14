package journal

import (
	"regexp"
	"strings"

	"github.com/germanloera/dast/internal/logging"
	"github.com/germanloera/dast/internal/ui"
)

const (
	hidden = "[REDACTED]"
	// maxText is how much of a message is kept.
	maxText = 2000
	// longestKey is how many lines a private key can have.
	longestKey = 200
)

var (
	escapes = regexp.MustCompile("\x1b(?:\\[[0-9;:<=>?]*[ -/]*[@-~]|[\\]PX^_][^\x07\x1b]*(?:\x07|\x1b\\\\)?|[ -/]*[0-~])")

	// What programs write into logs besides what logging.Redact knows.
	more = []struct {
		re   *regexp.Regexp
		with string
	}{
		{regexp.MustCompile(`(?i)(\s--?(?:password|passwd|pass|passphrase|secret|token|psk|api-?key|auth-token)\s+)("[^"]*"|'[^']*'|\S+)`), "${1}" + hidden},
		{regexp.MustCompile(`(?i)\b((?:pass(?:word|phrase|wd)?|secret|token)\s+(?:is|was|set to)\s*:?\s+)("[^"]*"|'[^']*'|\S+)`), "${1}" + hidden},
		{regexp.MustCompile(`(?i)\b(set-cookie|cookie|proxy-authorization|x-api-key|x-auth-token)(["']?\s*[:=]\s*).*`), "${1}${2}" + hidden},
		{regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?(?:basic|digest|negotiate)\s+)[^\s"']+`), "${1}" + hidden},
		{logging.KnownTokens, hidden},
		{regexp.MustCompile(`(?i)(` + logging.SecretNames + `["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&]+)`), "${1}" + hidden},
		{regexp.MustCompile(`(?i)(\bauth["']?\s*[=:]\s*["'])[a-z0-9+/]{8,}={0,2}`), "${1}" + hidden},
		{regexp.MustCompile(`(?i)(\b(?:sim-?)?pin["']?\s*[=:]\s*["']?)[0-9]{4,8}\b`), "${1}" + hidden},
		{regexp.MustCompile(`\$(?:2x|md5|sha1|apr1|scrypt|argon2[a-z]*)\$[^\s:]+`), hidden},
	}

	keyBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY`)
	keyEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY`)
	// keyBody is a line from the middle of a key. Checksums have no mixture
	// of small and capital letters.
	keyBody  = regexp.MustCompile(`(?:^|[\s:>])[A-Za-z0-9+/]{56,}={0,2}\s*$`)
	lower    = regexp.MustCompile(`[a-z]`)
	upper    = regexp.MustCompile(`[A-Z]`)
	lastWord = regexp.MustCompile(`\S+\s*$`)
)

// Mask hides passwords, tokens and keys that have a known form. It cannot find
// every secret.
func Mask(s string) string {
	// A colour in the middle of a word would hide it from the search.
	s = logging.Redact(escapes.ReplaceAllString(s, ""))
	for _, m := range more {
		s = m.re.ReplaceAllString(s, m.with)
	}
	if w := lastWord.FindString(s); keyBody.MatchString(s) && lower.MatchString(w) && upper.MatchString(w) {
		s = lastWord.ReplaceAllString(s, hidden)
	}
	return s
}

// masker hides what stretches over several messages. It is used in one
// direction: backwards a key begins with its end.
type masker struct {
	backwards bool
	inside    map[string]int // lines since the mark, for each writer
	count     int
}

func (m *masker) mask(who, s string) string {
	out := Mask(s)
	first, last := keyBegin.MatchString(s), keyEnd.MatchString(s)
	if m.backwards {
		first, last = last, first
	}
	if m.inside == nil {
		m.inside = map[string]int{}
	}
	n, in := m.inside[who]
	switch {
	case first && last:
	case first:
		m.inside[who], out = 1, hidden
	case last:
		delete(m.inside, who)
		out = hidden
	case in:
		if m.inside[who], out = n+1, hidden; n > longestKey {
			delete(m.inside, who)
		}
	}
	if strings.Contains(out, hidden) && !strings.Contains(s, hidden) {
		m.count++
	}
	if r := []rune(out); len(r) > maxText {
		out = string(r[:maxText]) + " ..."
	}
	return ui.Clean(strings.TrimRight(out, "\r\n"))
}
