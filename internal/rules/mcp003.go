package rules

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP003 detects hardcoded secrets in server env variables and HTTP headers.
type MCP003 struct{}

// ID returns the rule identifier.
func (MCP003) ID() string { return "MCP003" }

// Description returns a short summary of the rule.
func (MCP003) Description() string {
	return "Secrets in env and headers must reference environment variables or inputs, not hardcoded values"
}

// DefaultSeverity returns the default severity for MCP003.
func (MCP003) DefaultSeverity() Severity { return SeverityError }

var sensitiveSingleTokens = map[string]bool{
	"SECRET":        true,
	"TOKEN":         true,
	"PASSWORD":      true,
	"PASSWD":        true,
	"APIKEY":        true,
	"CREDENTIAL":    true,
	"CREDENTIALS":   true,
	"AUTHORIZATION": true,
	"AUTH":          true,
	"COOKIE":        true,
	"BEARER":        true,
	"PAT":           true,
}

var sensitiveKeyPairs = map[[2]string]bool{
	{"API", "KEY"}:     true,
	{"ACCESS", "KEY"}:  true,
	{"PRIVATE", "KEY"}: true,
	{"SECRET", "KEY"}:  true,
	{"CLIENT", "KEY"}:  true,
}

var secretValuePrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "github_pat_",
	"sk_live_", "sk_test_", "sk-",
	"AKIA", "ASIA", "xoxb-", "xoxp-", "xoxa-",
	"AIza", "glpat-", "npm_", "-----BEGIN ",
}

var placeholderSubstrings = []string{
	"YOUR_", "YOUR-",
	"PLACEHOLDER", "CHANGEME",
	"REPLACE_ME", "REPLACE-ME",
	"INSERT_", "INSERT-",
	"ENTER_", "PUT_YOUR",
}

var placeholderExact = map[string]bool{
	"example":     true,
	"todo":        true,
	"xxx":         true,
	"your_token":  true,
	"your-token":  true,
	"your_secret": true,
	"your-secret": true,
}

var nonSecretConfigWords = map[string]bool{
	"true":     true,
	"false":    true,
	"none":     true,
	"null":     true,
	"disabled": true,
	"enabled":  true,
	"oauth":    true,
	"oauth2":   true,
	"basic":    true,
	"bearer":   true,
}

var versionStringRe = regexp.MustCompile(`^v?\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?$`)

// Check inspects env and headers for hardcoded secrets while allowing ${VAR} and ${input:...} references.
func (MCP003) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		findings = append(findings, checkSecretMap(srv, "env", srv.Env)...)
		findings = append(findings, checkSecretMap(srv, "headers", srv.Headers)...)
	}
	return findings
}

func checkSecretMap(srv parser.Server, section string, values map[string]string) []Finding {
	var findings []Finding
	for _, key := range slices.Sorted(maps.Keys(values)) {
		val := strings.TrimSpace(values[key])
		if val == "" || isDynamicReference(val) || isPlaceholderValue(val) {
			continue
		}
		if hasSecretPrefix(val) || (isSensitiveKey(key) && !isNonSecretConfigValue(val)) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q has hardcoded secret in %s.%s", srv.Name, section, key),
				Hint:    "Use an environment variable (${ENV_VAR}) or VS Code input (${input:secret-id}) instead of a literal value",
				Server:  srv.Name,
				Line:    srv.Line,
			})
		}
	}
	return findings
}

func isDynamicReference(val string) bool {
	trimmed := stripAuthScheme(val)
	if strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}") {
		return true
	}
	if strings.HasPrefix(trimmed, "$") && !strings.ContainsAny(trimmed, " \t") {
		return len(trimmed) > 1
	}
	return false
}

func stripAuthScheme(val string) string {
	lower := strings.ToLower(val)
	for _, prefix := range []string{"bearer ", "basic ", "token "} {
		if strings.HasPrefix(lower, prefix) {
			return strings.TrimSpace(val[len(prefix):])
		}
	}
	return val
}

func isSensitiveKey(key string) bool {
	tokens := splitKeyTokens(key)
	for i, tok := range tokens {
		if sensitiveSingleTokens[tok] {
			return true
		}
		if i+1 < len(tokens) && sensitiveKeyPairs[[2]string{tok, tokens[i+1]}] {
			return true
		}
	}
	return false
}

func splitKeyTokens(key string) []string {
	runes := []rune(key)
	var tokens []string
	var cur []rune

	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToUpper(string(cur)))
			cur = cur[:0]
		}
	}

	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextIsLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextIsLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}

func hasSecretPrefix(val string) bool {
	trimmed := stripAuthScheme(val)
	for _, prefix := range secretValuePrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func isPlaceholderValue(val string) bool {
	trimmed := strings.TrimSpace(stripAuthScheme(val))
	if trimmed == "" {
		return false
	}
	if (strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">")) ||
		(strings.HasPrefix(trimmed, "{{") && strings.HasSuffix(trimmed, "}}")) {
		return true
	}

	lower := strings.ToLower(trimmed)
	if placeholderExact[lower] {
		return true
	}

	upper := strings.ToUpper(trimmed)
	if strings.HasSuffix(upper, "_HERE") || strings.HasSuffix(upper, "-HERE") {
		return true
	}
	for _, sub := range placeholderSubstrings {
		if strings.Contains(upper, sub) {
			return true
		}
	}

	body := stripKnownSecretPrefix(trimmed)
	return isRepeatedCharBody(body)
}

func stripKnownSecretPrefix(val string) string {
	for _, prefix := range secretValuePrefixes {
		if after, ok := strings.CutPrefix(val, prefix); ok {
			return after
		}
	}
	return val
}

func isRepeatedCharBody(s string) bool {
	var first rune
	count := 0
	for _, r := range s {
		if r == '-' || r == '_' {
			continue
		}
		if count == 0 {
			first = r
			count = 1
			continue
		}
		if r != first {
			return false
		}
		count++
	}
	return count >= 4
}

func isNonSecretConfigValue(val string) bool {
	trimmed := strings.TrimSpace(stripAuthScheme(val))
	if len(trimmed) < 6 {
		return true
	}
	if nonSecretConfigWords[strings.ToLower(trimmed)] {
		return true
	}
	return versionStringRe.MatchString(trimmed)
}
