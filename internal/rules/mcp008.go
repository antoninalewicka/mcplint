package rules

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP008 warns when a remote https:// MCP server has no authentication headers configured.
type MCP008 struct{}

// ID returns the rule identifier.
func (MCP008) ID() string { return "MCP008" }

// Description returns a short summary of the rule.
func (MCP008) Description() string {
	return "Remote https:// MCP servers should configure authentication headers"
}

// DefaultSeverity returns the default severity for MCP008.
func (MCP008) DefaultSeverity() Severity { return SeverityWarning }

// Check inspects remote https:// servers for missing authentication headers.
func (MCP008) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		rawURL := strings.TrimSpace(srv.URL)
		if rawURL == "" {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || !strings.EqualFold(u.Scheme, "https") {
			continue
		}
		host := u.Hostname()
		if host == "" || isLoopbackHost(host) || hasAuthHeader(srv.Headers) {
			continue
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf("server %q connects to remote https:// URL %q without authentication headers", srv.Name, rawURL),
			Hint:    "Add an Authorization or X-API-Key header using ${ENV_VAR} or ${input:...}, or ignore MCP008 if OAuth/mTLS is handled externally",
			Server:  srv.Name,
			Line:    srv.Line,
		})
	}
	return findings
}

func hasAuthHeader(headers map[string]string) bool {
	for k, v := range headers {
		if strings.TrimSpace(v) == "" {
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(k))
		if lower == "authorization" || lower == "cookie" ||
			strings.Contains(lower, "auth") ||
			strings.Contains(lower, "token") ||
			strings.Contains(lower, "api-key") ||
			strings.Contains(lower, "apikey") {
			return true
		}
	}
	return false
}
