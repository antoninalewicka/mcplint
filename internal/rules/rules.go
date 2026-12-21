// Package rules defines the security rule interface and execution engine for mcplint.
package rules

import (
	"cmp"
	"slices"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

// Severity indicates the impact level of a lint finding.
type Severity string

const (
	// SeverityInfo marks informational findings.
	SeverityInfo Severity = "info"
	// SeverityWarning marks non-blocking warnings.
	SeverityWarning Severity = "warning"
	// SeverityError marks high-risk security violations.
	SeverityError Severity = "error"
)

// Rank returns a numeric weight used to compare severities.
func (s Severity) Rank() int {
	switch s {
	case SeverityError:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Finding represents a single security issue reported by a rule.
type Finding struct {
	RuleID   string   `json:"ruleId"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	Hint     string   `json:"hint,omitempty"`
	File     string   `json:"file"`
	Server   string   `json:"server,omitempty"`
	Line     int      `json:"line,omitempty"`
}

// Rule inspects a parsed MCP configuration and reports findings.
type Rule interface {
	ID() string
	Description() string
	DefaultSeverity() Severity
	Check(cfg *parser.Config) []Finding
}

// Runner executes a set of rules against parsed MCP configurations.
type Runner struct {
	rules []Rule
}

// NewRunner creates a Runner with the provided rules.
func NewRunner(rules ...Rule) *Runner {
	return &Runner{rules: append([]Rule(nil), rules...)}
}

// Rules returns a copy of the registered rules.
func (r *Runner) Rules() []Rule {
	return append([]Rule(nil), r.rules...)
}

// Run executes all registered rules on cfg and returns deterministically sorted findings.
func (r *Runner) Run(cfg *parser.Config) []Finding {
	if cfg == nil {
		return nil
	}

	var out []Finding
	for _, rule := range r.rules {
		for _, f := range rule.Check(cfg) {
			if f.RuleID == "" {
				f.RuleID = rule.ID()
			}
			if f.Severity == "" {
				f.Severity = rule.DefaultSeverity()
			}
			if f.File == "" {
				f.File = cfg.Path
			}
			out = append(out, f)
		}
	}

	slices.SortFunc(out, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Server, b.Server),
			cmp.Compare(a.Message, b.Message),
		)
	})

	return out
}

// All returns the full set of built-in security rules in ID order.
func All() []Rule {
	return []Rule{
		MCP001{},
		MCP002{},
		MCP003{},
		MCP004{},
		MCP005{},
		MCP006{},
		MCP007{},
		MCP008{},
		MCP009{},
	}
}
