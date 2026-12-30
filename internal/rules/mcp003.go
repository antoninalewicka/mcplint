package rules

import (
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP003 detects hardcoded secrets in server env variables, HTTP headers, and CLI args.
type MCP003 struct{}

// ID returns the rule identifier.
func (MCP003) ID() string { return "MCP003" }

// Description returns a short summary of the rule.
func (MCP003) Description() string {
	return "Secrets in env, headers, and CLI args must reference environment variables or inputs, not hardcoded values"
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

var nonSecretTokenQualifiers = map[string]bool{
	"LIMIT":  true,
	"MAX":    true,
	"MIN":    true,
	"COUNT":  true,
	"BUDGET": true,
	"LENGTH": true,
	"SIZE":   true,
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
	"REPLACE_WITH_", "REPLACE-WITH-",
	"INSERT_", "INSERT-",
	"ENTER_", "ENTER-",
	"PUT_YOUR", "PUT-YOUR",
	"PASTE_YOUR", "PASTE-YOUR",
}

var placeholderExact = map[string]bool{
	"example":     true,
	"todo":        true,
	"xxx":         true,
	"your_token":  true,
	"your-token":  true,
	"your_secret": true,
	"your-secret": true,
	"my_token":    true,
	"my-token":    true,
	"my_secret":   true,
	"my-secret":   true,
	"my_api_key":  true,
	"my-api-key":  true,
	"my_key":      true,
	"my-key":      true,
	"my_password": true,
	"my-password": true,
}

var credentialFileExtensions = []string{
	".json", ".pem", ".key", ".crt", ".p12", ".pfx", ".env",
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

// Check inspects env, headers, and CLI args for hardcoded secrets while allowing ${VAR} and ${input:...} references.
func (MCP003) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		findings = append(findings, checkSecretMap(srv, "env", srv.Env)...)
		findings = append(findings, checkSecretMap(srv, "headers", srv.Headers)...)
		findings = append(findings, checkSecretArgs(srv)...)
	}
	return findings
}

func checkSecretMap(srv parser.Server, section string, values map[string]string) []Finding {
	var findings []Finding
	for _, key := range slices.Sorted(maps.Keys(values)) {
		if isHardcodedSecret(key, values[key]) {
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

func isHardcodedSecret(key, rawVal string) bool {
	val := strings.TrimSpace(rawVal)
	if val == "" || isDynamicReference(val) || isPlaceholderValue(val) {
		return false
	}
	return hasSecretPrefix(val) || (isSensitiveKey(key) && !isNonSecretConfigValue(val))
}

func checkSecretArgs(srv parser.Server) []Finding {
	const argHint = "Pass secrets via env (${ENV_VAR}) or ${input:...} instead of CLI args (which are also visible in process lists)"
	var findings []Finding
	args := srv.Args

	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}

		// Docker/container env flags: -e KEY=VALUE, --env KEY=VALUE, --env=KEY=VALUE.
		if envPair, consumedNext, ok := extractFlagValue(args, i, "-e", "--env"); ok {
			if consumedNext {
				i++
			}
			if k, v, hasEq := strings.Cut(envPair, "="); hasEq && isHardcodedSecret(k, v) {
				findings = append(findings, Finding{
					Message: fmt.Sprintf("server %q has hardcoded secret in args (-e %s)", srv.Name, k),
					Hint:    argHint,
					Server:  srv.Name,
					Line:    srv.Line,
				})
			}
			continue
		}

		// HTTP header flags: --header "Authorization: Bearer ...", -H "X-API-Key: ...".
		if headerVal, consumedNext, ok := extractFlagValue(args, i, "-H", "--header"); ok {
			if consumedNext {
				i++
			}
			if hName, hVal, hasColon := strings.Cut(headerVal, ":"); hasColon && isHardcodedSecret(hName, hVal) {
				findings = append(findings, Finding{
					Message: fmt.Sprintf("server %q has hardcoded secret in args (--header %s)", srv.Name, strings.TrimSpace(hName)),
					Hint:    argHint,
					Server:  srv.Name,
					Line:    srv.Line,
				})
			}
			continue
		}

		// Generic CLI flags: --api-key=VALUE, --token VALUE, --password=VALUE, etc.
		if strings.HasPrefix(arg, "-") {
			flagPart, valPart, hasEq := strings.Cut(arg, "=")
			flagKey := strings.TrimLeft(flagPart, "-")
			if flagKey == "" {
				continue
			}
			if hasEq {
				if isHardcodedSecret(flagKey, valPart) {
					findings = append(findings, Finding{
						Message: fmt.Sprintf("server %q has hardcoded secret in args (%s)", srv.Name, flagPart),
						Hint:    argHint,
						Server:  srv.Name,
						Line:    srv.Line,
					})
				}
				continue
			}
			if isSensitiveKey(flagKey) && i+1 < len(args) {
				next := strings.TrimSpace(args[i+1])
				if next != "" && !strings.HasPrefix(next, "-") {
					if isHardcodedSecret(flagKey, next) {
						findings = append(findings, Finding{
							Message: fmt.Sprintf("server %q has hardcoded secret in args (%s)", srv.Name, flagPart),
							Hint:    argHint,
							Server:  srv.Name,
							Line:    srv.Line,
						})
					}
					i++
					continue
				}
			}
			continue
		}

		// Standalone argument with a known high-confidence secret prefix (skip URLs handled by MCP011).
		if !strings.Contains(arg, "://") && !isDynamicReference(arg) && !isPlaceholderValue(arg) && hasSecretPrefix(arg) {
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q has hardcoded secret in args", srv.Name),
				Hint:    argHint,
				Server:  srv.Name,
				Line:    srv.Line,
			})
		}
	}
	return findings
}

func extractFlagValue(args []string, idx int, names ...string) (val string, consumedNext bool, ok bool) {
	arg := strings.TrimSpace(args[idx])
	for _, name := range names {
		if arg == name {
			if idx+1 < len(args) {
				return strings.TrimSpace(args[idx+1]), true, true
			}
			return "", false, false
		}
		if strings.HasPrefix(arg, name+"=") {
			return strings.TrimSpace(arg[len(name)+1:]), false, true
		}
	}
	return "", false, false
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

var pathSuffixTokens = map[string]bool{
	"PATH":      true,
	"FILE":      true,
	"FILEPATH":  true,
	"DIR":       true,
	"DIRECTORY": true,
	"FOLDER":    true,
}

func isSensitiveKey(key string) bool {
	tokens := splitKeyTokens(key)
	if len(tokens) == 0 || pathSuffixTokens[tokens[len(tokens)-1]] {
		return false
	}
	hasTokenOnly := false
	hasNonSecretQualifier := false

	for i, tok := range tokens {
		if nonSecretTokenQualifiers[tok] {
			hasNonSecretQualifier = true
		}
		if sensitiveSingleTokens[tok] {
			if tok == "TOKEN" {
				hasTokenOnly = true
				continue
			}
			return true
		}
		if i+1 < len(tokens) && sensitiveKeyPairs[[2]string{tok, tokens[i+1]}] {
			return true
		}
	}
	return hasTokenOnly && !hasNonSecretQualifier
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
		(strings.HasPrefix(trimmed, "{{") && strings.HasSuffix(trimmed, "}}")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		return true
	}
	if strings.HasSuffix(trimmed, "...") || strings.HasSuffix(trimmed, "…") {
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
	return isRepeatedCharBody(body) || hasRepeatedCharRun(body, 6)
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

func hasRepeatedCharRun(s string, minRun int) bool {
	var prev rune
	run := 0
	for _, r := range s {
		if r == prev {
			run++
			if run >= minRun {
				return true
			}
		} else {
			prev = r
			run = 1
		}
	}
	return false
}

func isNonSecretConfigValue(val string) bool {
	trimmed := strings.TrimSpace(stripAuthScheme(val))
	if len(trimmed) < 6 {
		return true
	}
	if nonSecretConfigWords[strings.ToLower(trimmed)] {
		return true
	}
	if versionStringRe.MatchString(trimmed) {
		return true
	}
	if isFilePathValue(trimmed) || isCredentialProviderName(trimmed) {
		return true
	}
	return len(trimmed) < 16 && isSingleCharClass(trimmed) && shannonEntropy(trimmed) < 2.6
}

func isSingleCharClass(s string) bool {
	var hasLower, hasUpper, hasDigit, hasOther bool
	for _, r := range s {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasOther = true
		}
	}
	classes := 0
	for _, present := range []bool{hasLower, hasUpper, hasDigit, hasOther} {
		if present {
			classes++
		}
	}
	return classes <= 1
}

func isFilePathValue(val string) bool {
	if strings.ContainsAny(val, " \t") {
		return false
	}
	for _, prefix := range []string{"/", "./", "../", "~/"} {
		if strings.HasPrefix(val, prefix) {
			return true
		}
	}
	lower := strings.ToLower(val)
	for _, ext := range credentialFileExtensions {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func isCredentialProviderName(val string) bool {
	if !strings.HasSuffix(val, "Credential") && !strings.HasSuffix(val, "Credentials") {
		return false
	}
	for i, r := range val {
		if !unicode.IsLetter(r) {
			return false
		}
		if i == 0 && !unicode.IsUpper(r) {
			return false
		}
	}
	return len(val) > len("Credential")
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	var entropy float64
	fTotal := float64(total)
	for _, c := range counts {
		p := float64(c) / fTotal
		entropy -= p * math.Log2(p)
	}
	return entropy
}
