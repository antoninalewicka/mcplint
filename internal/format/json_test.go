package format

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/antoninalewicka/mcplint/internal/rules"
)

func TestWriteJSON(t *testing.T) {
	findings := []rules.Finding{
		{
			RuleID:   "MCP001",
			Severity: rules.SeverityError,
			Message:  `unpinned npx package "@scope/pkg"`,
			Hint:     "pin an exact version, e.g. @scope/pkg@1.0.0",
			File:     ".mcp.json",
			Server:   "fs",
			Line:     4,
		},
	}

	var buf bytes.Buffer
	if err := WriteJSON(&buf, findings); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}

	var decoded []rules.Finding
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}
	if len(decoded) != 1 || decoded[0] != findings[0] {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", decoded, findings)
	}
}

func TestWriteJSONEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, nil); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	if buf.String() != "[]\n" {
		t.Fatalf("got %q, want %q", buf.String(), "[]\n")
	}
}
