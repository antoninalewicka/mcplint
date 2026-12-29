package rules

import (
	"fmt"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP016 warns when autoApprove or alwaysAllow uses wildcard entries that disable human-in-the-loop approval.
type MCP016 struct{}

// ID returns the rule identifier.
func (MCP016) ID() string { return "MCP016" }

// Description returns a short summary of the rule.
func (MCP016) Description() string {
	return "Avoid wildcard entries in autoApprove or alwaysAllow tool approval lists"
}

// DefaultSeverity returns the default severity for MCP016.
func (MCP016) DefaultSeverity() Severity { return SeverityWarning }

// Check inspects autoApprove and alwaysAllow lists for wildcard entries.
func (MCP016) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, srv := range cfg.Servers {
		findings = append(findings, checkApprovalList(srv, "autoApprove", srv.AutoApprove)...)
		findings = append(findings, checkApprovalList(srv, "alwaysAllow", srv.AlwaysAllow)...)
	}
	return findings
}

func checkApprovalList(srv parser.Server, field string, entries parser.ApprovalList) []Finding {
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if isBroadApprovalEntry(entry) {
			return []Finding{{
				Message: fmt.Sprintf("server %q uses wildcard %q in %s, bypassing tool confirmation", srv.Name, entry, field),
				Hint:    "List specific read-only tool names explicitly instead of using wildcards in " + field,
				Server:  srv.Name,
				Line:    srv.Line,
			}}
		}
	}
	return nil
}

func isBroadApprovalEntry(entry string) bool {
	if entry == "" {
		return false
	}
	if strings.Contains(entry, "*") {
		return true
	}
	return strings.EqualFold(entry, "all")
}
