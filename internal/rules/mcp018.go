package rules

import (
	"fmt"
	"slices"
	"strings"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// MCP018 warns when a VS Code MCP input prompt for a secret omits "password": true.
type MCP018 struct{}

// ID returns the rule identifier.
func (MCP018) ID() string { return "MCP018" }

// Description returns a short summary of the rule.
func (MCP018) Description() string {
	return "VS Code MCP input prompts for secrets should set \"password\": true to mask user input"
}

// DefaultSeverity returns the default severity for MCP018.
func (MCP018) DefaultSeverity() Severity { return SeverityWarning }

// Check inspects top-level inputs[] definitions for secret prompts missing "password": true.
func (MCP018) Check(cfg *parser.Config) []Finding {
	var findings []Finding
	for _, inp := range cfg.Inputs {
		if inp.Password {
			continue
		}
		if slices.Contains(inp.IgnoredRules, "*") || slices.Contains(inp.IgnoredRules, "MCP018") {
			continue
		}
		// Only promptString (or omitted type) accepts "password": true; pickString and command do not.
		typ := strings.TrimSpace(inp.Type)
		if typ != "" && !strings.EqualFold(typ, "promptString") {
			continue
		}
		if !isSensitiveKey(inp.ID) && !isSensitiveKey(inp.Description) {
			continue
		}
		label := inp.ID
		if label == "" {
			label = inp.Description
		}
		findings = append(findings, Finding{
			Message: fmt.Sprintf("input prompt %q requests a secret without \"password\": true", label),
			Hint:    "Add \"password\": true to this input definition so VS Code masks the typed secret",
			Line:    inp.Line,
		})
	}
	return findings
}
