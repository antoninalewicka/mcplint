package format

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/antoninalewicka/mcplint/internal/rules"
)

func TestWriteSARIF(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "MCP001",
			Severity: rules.SeverityError,
			Message:  `unpinned npx package "@scope/pkg"`,
			Hint:     "pin an exact version",
			File:     "./.mcp.json",
			Server:   "fs",
			Line:     5,
		},
		{
			RuleID:   "MCP008",
			Severity: rules.SeverityInfo,
			Message:  "informational check",
			File:     ".vscode/mcp.json",
		},
	}

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, findings, rules.All(), "1.0.0"); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}

	var got sarifLog
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if got.Version != "2.1.0" || got.Schema != sarifSchema {
		t.Fatalf("unexpected SARIF header: version=%q schema=%q", got.Version, got.Schema)
	}
	if len(got.Runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(got.Runs))
	}

	run := got.Runs[0]
	if run.Tool.Driver.Name != "mcplint" || run.Tool.Driver.Version != "1.0.0" {
		t.Errorf("unexpected driver: %+v", run.Tool.Driver)
	}
	if len(run.Tool.Driver.Rules) != len(rules.All()) {
		t.Errorf("got %d driver rules, want %d", len(run.Tool.Driver.Rules), len(rules.All()))
	}
	for _, r := range run.Tool.Driver.Rules {
		wantURI := toolInfoURI + "/blob/main/docs/rules.md#" + strings.ToLower(r.ID)
		if r.HelpURI != wantURI {
			t.Errorf("rule %s helpUri = %q, want %q", r.ID, r.HelpURI, wantURI)
		}
	}
	if len(run.Results) != 2 {
		t.Fatalf("got %d results, want 2", len(run.Results))
	}

	first := run.Results[0]
	if first.RuleID != "MCP001" || first.Level != "error" {
		t.Errorf("unexpected first result: %+v", first)
	}
	if !strings.Contains(first.Message.Text, "hint: pin an exact version") {
		t.Errorf("expected hint in SARIF message, got %q", first.Message.Text)
	}
	loc := first.Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != ".mcp.json" || loc.Region == nil || loc.Region.StartLine != 5 {
		t.Errorf("unexpected first location: %+v", loc)
	}

	second := run.Results[1]
	if second.Level != "note" || second.Locations[0].PhysicalLocation.Region != nil {
		t.Errorf("unexpected second result: %+v", second)
	}
}

func TestWriteSARIFEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, nil, nil, ""); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"results": []`) || !strings.Contains(buf.String(), `"rules": []`) {
		t.Fatalf("expected empty JSON arrays in SARIF output:\n%s", buf.String())
	}
}
