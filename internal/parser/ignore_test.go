package parser

import (
	"slices"
	"testing"
)

func TestParseInlineIgnores(t *testing.T) {
	input := `{
  "mcpServers": {
    // mcplint ignore=MCP001,MCP006 -- local dev tool
    "above": {
      "command": "npx",
      "args": ["-y", "pkg", "/"]
    },
    "same-line": { // mcplint ignore=MCP008
      "url": "https://api.example.com/mcp"
    },
    "inside": {
      // mcplint ignore=mcp004
      "url": "http://internal.example.com/mcp"
    },
    "in-string": {
      "url": "https://example.com// mcplint ignore=MCP008"
    },
    "inline-does-not-leak": { "url": "https://a.example.com/mcp" }, // mcplint ignore=MCP008
    "neighbor": {
      "url": "https://b.example.com/mcp"
    },
    // mcplint ignore=all
    "wildcard": {
      "url": "http://example.com/mcp"
    }
  }
}`

	cfg, err := Parse(".vscode/mcp.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	got := make(map[string][]string, len(cfg.Servers))
	for _, s := range cfg.Servers {
		got[s.Name] = s.IgnoredRules
	}

	want := map[string][]string{
		"above":                {"MCP001", "MCP006"},
		"same-line":            {"MCP008"},
		"inside":               {"MCP004"},
		"in-string":            nil,
		"inline-does-not-leak": {"MCP008"},
		"neighbor":             nil,
		"wildcard":             {"*"},
	}

	for name, wantRules := range want {
		if !slices.Equal(got[name], wantRules) {
			t.Errorf("server %q: IgnoredRules = %v, want %v", name, got[name], wantRules)
		}
	}
}
