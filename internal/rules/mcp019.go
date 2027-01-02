package rules

import (
	"fmt"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP019 reports servers configured with the deprecated SSE transport (replaced by Streamable HTTP in MCP 2025-03-26).
type MCP019 struct{}

// ID returns the rule identifier.
func (MCP019) ID() string { return "MCP019" }

// Description returns a short summary of the rule.
func (MCP019) Description() string {
	return "Legacy SSE transport is deprecated in favor of Streamable HTTP (type: \"http\")"
}

// DefaultSeverity returns the default severity for MCP019.
func (MCP019) DefaultSeverity() Severity { return SeverityInfo }

// Check inspects servers for explicit "type": "sse" transport declarations.
func (MCP019) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		if strings.EqualFold(strings.TrimSpace(srv.Type), "sse") {
			findings = append(findings, Finding{
				Message: fmt.Sprintf("server %q uses deprecated \"sse\" transport", srv.Name),
				Hint:    "Migrate to Streamable HTTP (\"type\": \"http\") if the server supports it",
				Server:  srv.Name,
				Line:    srv.Line,
			})
		}
	}
	return findings
}
