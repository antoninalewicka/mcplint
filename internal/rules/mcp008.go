package rules

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP008 reports when a remote https:// MCP server has no static authentication headers configured.
type MCP008 struct{}

// ID returns the rule identifier.
func (MCP008) ID() string { return "MCP008" }

// Description returns a short summary of the rule.
func (MCP008) Description() string {
	return "Remote https:// MCP servers without static authentication headers (may use OAuth 2.1 or be public read-only)"
}

// DefaultSeverity returns the default severity for MCP008.
func (MCP008) DefaultSeverity() Severity { return SeverityInfo }

// knownPublicOrOAuthHosts lists well-known MCP endpoints that use dynamic OAuth 2.1
// discovery or serve public read-only documentation without static headers.
var knownPublicOrOAuthHosts = map[string]bool{
	"api.githubcopilot.com":   true,
	"docs.langchain.com":      true,
	"docs.mcp.cloudflare.com": true,
	"gitmcp.io":               true,
	"learn.microsoft.com":     true,
	"mcp.atlassian.com":       true,
	"mcp.context7.com":        true,
	"mcp.deepwiki.com":        true,
	"mcp.docs.astro.build":    true,
	"mcp.figma.com":           true,
	"mcp.sentry.dev":          true,
	"mcp.supabase.com":        true,
	"mcp.svelte.dev":          true,
	"mcp.vercel.com":          true,
}

// Check inspects remote https:// servers for missing static authentication headers.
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
		if host == "" || isLoopbackHost(host) || knownPublicOrOAuthHosts[strings.ToLower(host)] || hasAuthHeader(srv.Headers) {
			continue
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf("server %q connects to remote https:// URL %q without static authentication headers", srv.Name, rawURL),
			Hint:    "Add an Authorization or X-API-Key header (${ENV_VAR} or ${input:...}), or allow the host in .mcplint.yaml if it uses dynamic OAuth 2.1 or is public read-only",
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
