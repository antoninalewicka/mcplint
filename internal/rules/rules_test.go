package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/antoninalewicka/mcplint/internal/config"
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
		"MCP010", "MCP011", "MCP012",
		"MCP013", "MCP014", "MCP015",
		"MCP016", "MCP017", "MCP018",
		"MCP019",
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

func TestRunnerWithConfigFiltering(t *testing.T) {
	lintCfg := &config.Config{
		Ignore:       []string{"MCP009"},
		AllowedHosts: []string{"*.corp.internal"},
		Servers: map[string]config.RuleOverride{
			"legacy": {Ignore: []string{"MCP001"}},
		},
		Files: map[string]config.RuleOverride{
			"examples/*.json": {Ignore: []string{"MCP006"}},
		},
	}

	mcpCfg := &parser.Config{
		Path: "examples/dev.json",
		Servers: []parser.Server{
			{Name: "legacy", Command: "npx", Args: []string{"-y", "@scope/pkg"}, Line: 3},
			{Name: "shell", Command: "sh", Args: []string{"-c", "echo hi"}, Line: 6},
			{Name: "fs", Command: "mcp-fs", Args: []string{"/"}, Line: 9},
			{Name: "corp-http", URL: "http://mcp.corp.internal:8080", Line: 12},
			{Name: "corp-https", URL: "https://api.corp.internal/mcp", Line: 15},
			// Cloud metadata must not be bypassed by allowed_hosts.
			{Name: "imds", URL: "http://metadata.google.internal/computeMetadata/v1/", Line: 18},
		},
	}

	// Only imds should remain (MCP004 + MCP005), because metadata.google.internal is not *.corp.internal
	// and MCP005 is never bypassed by allowed_hosts.
	lintCfg.AllowedHosts = append(lintCfg.AllowedHosts, "metadata.google.internal")

	got := NewRunner(All()...).WithConfig(lintCfg).Run(mcpCfg)
	if len(got) != 1 || got[0].RuleID != "MCP005" || got[0].Server != "imds" {
		t.Fatalf("got %+v, want single MCP005 finding on imds", got)
	}
}

func TestRunnerInlineIgnoreComments(t *testing.T) {
	input := `{
  "mcpServers": {
    // mcplint ignore=MCP001,MCP006
    "dev-fs": {
      "command": "npx",
      "args": ["-y", "@example/fs", "/"]
    },
    "docs": {
      // mcplint ignore=MCP008 -- mTLS proxy handles auth
      "url": "https://docs.example.com/mcp"
    },
    "still-flagged": {
      // mcplint ignore=MCP001
      "url": "http://remote.example.com/mcp"
    }
  }
}`

	cfg, err := parser.Parse(".vscode/mcp.json", []byte(input))
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}

	got := NewRunner(All()...).Run(cfg)
	if len(got) != 1 || got[0].Server != "still-flagged" || got[0].RuleID != "MCP004" {
		t.Fatalf("got %+v, want single MCP004 finding on still-flagged", got)
	}
}

func TestJSONSchemaRuleIDEnumMatchesAll(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "schemas", "mcplint.schema.json"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	var schema struct {
		Defs struct {
			RuleID struct {
				Enum []string `json:"enum"`
			} `json:"ruleID"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("parse schema: %v", err)
	}

	all := All()
	if len(schema.Defs.RuleID.Enum) != len(all) {
		t.Fatalf("schema ruleID enum has %d entries, want %d", len(schema.Defs.RuleID.Enum), len(all))
	}
	for i, rule := range all {
		if schema.Defs.RuleID.Enum[i] != rule.ID() {
			t.Errorf("schema ruleID[%d] = %q, want %q", i, schema.Defs.RuleID.Enum[i], rule.ID())
		}
	}
}
