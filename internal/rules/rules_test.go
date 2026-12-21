package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

type stubRule struct {
	id       string
	severity Severity
	findings []Finding
}

func (s stubRule) ID() string                { return s.id }
func (s stubRule) Description() string       { return "stub rule" }
func (s stubRule) DefaultSeverity() Severity { return s.severity }
func (s stubRule) Check(*parser.Config) []Finding {
	return s.findings
}

func TestRunnerDefaultsAndDeterministicOrder(t *testing.T) {
	r := NewRunner(
		stubRule{
			id:       "MCP002",
			severity: SeverityError,
			findings: []Finding{
				{Server: "b", Line: 10, Message: "late finding"},
				{Server: "a", Line: 5, Message: "second on line 5"},
			},
		},
		stubRule{
			id:       "MCP001",
			severity: SeverityWarning,
			findings: []Finding{
				{Server: "a", Line: 5, Message: "first on line 5"},
			},
		},
	)

	cfg := &parser.Config{Path: ".mcp.json"}
	got := r.Run(cfg)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3", len(got))
	}

	if got[0].RuleID != "MCP001" || got[0].Severity != SeverityWarning || got[0].File != ".mcp.json" {
		t.Errorf("unexpected first finding: %+v", got[0])
	}
	if got[1].RuleID != "MCP002" || got[1].Line != 5 || got[1].Severity != SeverityError {
		t.Errorf("unexpected second finding: %+v", got[1])
	}
	if got[2].RuleID != "MCP002" || got[2].Line != 10 {
		t.Errorf("unexpected third finding: %+v", got[2])
	}
}

func TestRunnerNilConfig(t *testing.T) {
	r := NewRunner(stubRule{id: "MCP001", severity: SeverityError})
	if got := r.Run(nil); got != nil {
		t.Fatalf("got %v, want nil", got)
	}
}

func TestSeverityRank(t *testing.T) {
	if SeverityError.Rank() <= SeverityWarning.Rank() || SeverityWarning.Rank() <= SeverityInfo.Rank() {
		t.Fatalf("unexpected severity ranking: error=%d warning=%d info=%d",
			SeverityError.Rank(), SeverityWarning.Rank(), SeverityInfo.Rank())
	}
}

func TestAll(t *testing.T) {
	all := All()
	wantIDs := []string{
		"MCP001", "MCP002", "MCP003",
		"MCP004", "MCP005", "MCP006",
		"MCP007", "MCP008", "MCP009",
	}
	if len(all) != len(wantIDs) {
		t.Fatalf("got %d rules, want %d", len(all), len(wantIDs))
	}
	for i, rule := range all {
		if rule.ID() != wantIDs[i] {
			t.Errorf("rule[%d].ID() = %q, want %q", i, rule.ID(), wantIDs[i])
		}
		if rule.DefaultSeverity().Rank() == 0 {
			t.Errorf("rule %s has invalid default severity %q", rule.ID(), rule.DefaultSeverity())
		}
		if rule.Description() == "" {
			t.Errorf("rule %s has empty description", rule.ID())
		}
	}
}
