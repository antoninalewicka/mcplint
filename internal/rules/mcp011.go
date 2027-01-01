package rules

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP011 detects hardcoded credentials in URL userinfo or query parameters.
type MCP011 struct{}

// ID returns the rule identifier.
func (MCP011) ID() string { return "MCP011" }

// Description returns a short summary of the rule.
func (MCP011) Description() string {
	return "Server URLs must not contain hardcoded credentials in userinfo or query parameters"
}

// DefaultSeverity returns the default severity for MCP011.
func (MCP011) DefaultSeverity() Severity { return SeverityError }

var extraSensitiveQueryKeys = map[string]struct{}{
	"key":          {},
	"api-key":      {},
	"access-token": {},
	"auth-token":   {},
	"pass":         {},
	"pwd":          {},
}

var devDefaultCredPairs = map[[2]string]bool{
	{"postgres", "postgres"}: true,
	{"root", "root"}:         true,
	{"user", "pass"}:         true,
	{"user", "password"}:     true,
	{"admin", "admin"}:       true,
	{"admin", "password"}:    true,
	{"test", "test"}:         true,
	{"dev", "dev"}:           true,
}

// Check inspects server URLs, URL-valued arguments, and env variables for hardcoded credentials.
func (MCP011) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		if raw := strings.TrimSpace(srv.URL); raw != "" {
			findings = append(findings, checkURLCredentials(srv, "url", raw)...)
		}
		for _, arg := range srv.Args {
			if raw := extractURL(arg); raw != "" {
				findings = append(findings, checkURLCredentials(srv, "args", raw)...)
			}
		}
		for _, key := range slices.Sorted(maps.Keys(srv.Env)) {
			if raw := extractURL(srv.Env[key]); raw != "" {
				findings = append(findings, checkURLCredentials(srv, "env."+key, raw)...)
			}
		}
	}
	return findings
}

func checkURLCredentials(srv parser.Server, location, rawURL string) []Finding {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}

	localHost := isLocalOrDevHost(u.Hostname())
	var findings []Finding
	if u.User != nil {
		pass, hasPass := u.User.Password()
		user := u.User.Username()
		if (hasPass && pass != "" && !isDynamicReference(pass) && !isPlaceholderValue(pass)) ||
			(!hasPass && user != "" && !isDynamicReference(user) && !isPlaceholderValue(user) && hasSecretPrefix(user)) {
			sev := SeverityError
			if localHost || (hasPass && isDevDefaultCredentials(user, pass)) {
				sev = SeverityWarning
			}
			findings = append(findings, Finding{
				Severity: sev,
				Message:  fmt.Sprintf("server %q has hardcoded credentials in %s userinfo", srv.Name, location),
				Hint:     "Move credentials to environment variables (${ENV_VAR}) or headers instead of embedding them in URLs",
				Server:   srv.Name,
				Line:     srv.Line,
			})
		}
	}

	q := u.Query()
	for _, key := range slices.Sorted(maps.Keys(q)) {
		for _, rawVal := range q[key] {
			val := strings.TrimSpace(rawVal)
			if val == "" || isDynamicReference(val) || isPlaceholderValue(val) {
				continue
			}
			if hasSecretPrefix(val) || (isSensitiveQueryKey(key) && !isNonSecretConfigValue(val)) {
				sev := SeverityError
				if localHost {
					sev = SeverityWarning
				}
				findings = append(findings, Finding{
					Severity: sev,
					Message:  fmt.Sprintf("server %q has hardcoded credential in %s query parameter %q", srv.Name, location, key),
					Hint:     "Pass tokens via Authorization headers with ${ENV_VAR} instead of URL query parameters",
					Server:   srv.Name,
					Line:     srv.Line,
				})
				break
			}
		}
	}

	return findings
}

func isLocalOrDevHost(host string) bool {
	if isLoopbackHost(host) {
		return true
	}
	switch strings.ToLower(host) {
	case "0.0.0.0", "::", "host.docker.internal", "gateway.docker.internal":
		return true
	}
	return false
}

func isDevDefaultCredentials(user, pass string) bool {
	return devDefaultCredPairs[[2]string{strings.ToLower(user), strings.ToLower(pass)}]
}

func isSensitiveQueryKey(key string) bool {
	if isSensitiveKey(key) {
		return true
	}
	_, ok := extraSensitiveQueryKeys[strings.ToLower(key)]
	return ok
}

func extractURL(arg string) string {
	idx := strings.Index(arg, "://")
	if idx <= 0 {
		return ""
	}
	start := idx
	for start > 0 && isSchemeChar(arg[start-1]) {
		start--
	}
	if start == idx {
		return ""
	}
	return strings.TrimSpace(arg[start:])
}

func isSchemeChar(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '+' || b == '-' || b == '.'
}
