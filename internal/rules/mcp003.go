package rules

import (
	"fmt"
	"maps"
	"slices"
	"strings"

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

var sensitiveKeyTokens = []string{
	"SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY",
	"ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL", "AUTHORIZATION",
	"AUTH", "COOKIE", "BEARER",
}

var secretValuePrefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "github_pat_",
	"sk-", "sk_live_", "sk_test_",
	"AKIA", "ASIA", "xoxb-", "xoxp-", "xoxa-",
	"AIza", "glpat-", "npm_", "-----BEGIN ",
}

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
		if val == "" || isDynamicReference(val) {
			continue
		}
		if hasSecretPrefix(val) || isSensitiveKey(key) {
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
	upper := strings.ToUpper(key)
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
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
