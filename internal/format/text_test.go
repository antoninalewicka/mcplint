package format

import (
	"bytes"
	"strings"
	"testing"

	"github.com/antoninalewicka/mcplint/internal/rules"
)

func TestWriteTextPlain(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "MCP001",
			Severity: rules.SeverityError,
			Message:  `unpinned npx package "@scope/pkg"`,
			Hint:     "pin an exact version",
			File:     ".mcp.json",
			Server:   "fs",
			Line:     4,
		},
		{
			RuleID:   "MCP008",
			Severity: rules.SeverityWarning,
			Message:  "remote server has no auth headers",
			File:     ".vscode/mcp.json",
			Server:   "remote",
			Line:     12,
		},
	}

	var buf bytes.Buffer
	if err := WriteText(&buf, findings, false); err != nil {
		t.Fatalf("WriteText failed: %v", err)
	}

	want := strings.Join([]string{
		`.mcp.json:4  error    MCP001  [fs] unpinned npx package "@scope/pkg"`,
		`  hint: pin an exact version`,
		`.vscode/mcp.json:12  warning  MCP008  [remote] remote server has no auth headers`,
		``,
		`Found 2 issues (1 error, 1 warning)`,
		``,
	}, "\n")

	if buf.String() != want {
		t.Fatalf("unexpected output:\ngot:\n%s\nwant:\n%s", buf.String(), want)
	}
}

func TestWriteTextColor(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "MCP003",
			Severity: rules.SeverityError,
			Message:  "hardcoded secret",
			Hint:     "use ${ENV_VAR}",
			File:     ".mcp.json",
		},
	}

	var buf bytes.Buffer
	if err := WriteText(&buf, findings, true); err != nil {
		t.Fatalf("WriteText failed: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, ansiRed) || !strings.Contains(out, ansiBold) || !strings.Contains(out, ansiDim) {
		t.Errorf("expected ANSI color codes in output: %q", out)
	}
	if !strings.Contains(out, "Found 1 issue (1 error)") {
		t.Errorf("expected singular summary, got: %q", out)
	}
}

func TestWriteTextEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, nil, false); err != nil {
		t.Fatalf("WriteText failed: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected empty output for no findings, got %q", buf.String())
	}
}
