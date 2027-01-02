// Package rules defines the security rule interface and execution engine for mcplint.
package rules

import (
	"cmp"
	"net/url"
	"slices"

	"github.com/antoninalewicka/mcplint/internal/config"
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
	cfg   *config.Config
}

// NewRunner creates a Runner with the provided rules.
func NewRunner(rules ...Rule) *Runner {
	return &Runner{rules: append([]Rule(nil), rules...)}
}

// WithConfig attaches an optional .mcplint.yaml configuration used to filter findings.
func (r *Runner) WithConfig(cfg *config.Config) *Runner {
	r.cfg = cfg
	return r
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

	hosts := serverHosts(cfg)
	inlineIgnores := serverInlineIgnores(cfg)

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
			if r.isSuppressed(f, hosts[f.Server], inlineIgnores[f.Server]) {
				continue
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

func (r *Runner) isSuppressed(f Finding, host string, inline map[string]bool) bool {
	if inline["*"] || inline[f.RuleID] {
		return true
	}
	if r.cfg == nil {
		return false
	}
	if r.cfg.IsIgnored(f.RuleID, f.File, f.Server) {
		return true
	}
	if (f.RuleID == "MCP004" || f.RuleID == "MCP008") && r.cfg.IsHostAllowed(host) {
		return true
	}
	return false
}

func serverInlineIgnores(cfg *parser.Config) map[string]map[string]bool {
	ignores := make(map[string]map[string]bool)
	for _, srv := range cfg.Servers {
		if len(srv.IgnoredRules) == 0 {
			continue
		}
		set := make(map[string]bool, len(srv.IgnoredRules))
		for _, id := range srv.IgnoredRules {
			set[id] = true
		}
		ignores[srv.Name] = set
	}
	return ignores
}

func serverHosts(cfg *parser.Config) map[string]string {
	hosts := make(map[string]string, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		if srv.URL == "" {
			continue
		}
		if u, err := url.Parse(srv.URL); err == nil && u.Hostname() != "" {
			hosts[srv.Name] = u.Hostname()
		}
	}
	return hosts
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
		MCP010{},
		MCP011{},
		MCP012{},
		MCP013{},
		MCP014{},
		MCP015{},
		MCP016{},
		MCP017{},
		MCP018{},
		MCP019{},
	}
}
