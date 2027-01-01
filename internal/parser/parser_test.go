package parser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseMCPServers(t *testing.T) {
	input := `{
		"mcpServers": {
			"zeta": {"command": "npx", "args": ["-y", "pkg"], "env": {"TOKEN": "abc"}},
			"alpha": {"url": "https://example.com/mcp", "headers": {"Authorization": "Bearer x"}}
		}
	}`

	cfg, err := Parse(".mcp.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Servers) != 2 {
		t.Fatalf("got %d servers, want 2", len(cfg.Servers))
	}
	if cfg.Servers[0].Name != "alpha" || cfg.Servers[0].URL != "https://example.com/mcp" {
		t.Errorf("unexpected first server: %+v", cfg.Servers[0])
	}
	if cfg.Servers[1].Name != "zeta" || cfg.Servers[1].Command != "npx" {
		t.Errorf("unexpected second server: %+v", cfg.Servers[1])
	}
}

func TestParseVSCodeServers(t *testing.T) {
	input := `{"servers": {"local": {"type": "stdio", "command": "uvx", "args": ["mcp-server"]}}}`

	cfg, err := Parse(".vscode/mcp.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Servers) != 1 || cfg.Servers[0].Name != "local" || cfg.Servers[0].Type != "stdio" {
		t.Fatalf("unexpected servers: %+v", cfg.Servers)
	}
}

func TestParseInvalidJSON(t *testing.T) {
	if _, err := Parse("bad.json", []byte(`{invalid`)); err == nil {
		t.Fatal("expected error for invalid JSON, got nil")
	}
}

func TestParseServersArrayFriendlyError(t *testing.T) {
	for _, field := range []string{"servers", "mcpServers"} {
		input := `{"` + field + `": [{"name": "local", "command": "npx"}]}`
		_, err := Parse(".vscode/mcp.json", []byte(input))
		if err == nil {
			t.Fatalf("%s: expected error for array schema, got nil", field)
		}
		want := `"` + field + `" must be a JSON object mapping server names to configs, got array`
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got error %q, want substring %q", field, err.Error(), want)
		}
	}
}

func TestParseApprovalLists(t *testing.T) {
	input := `{
		"mcpServers": {
			"arr": {"command": "node", "autoApprove": ["read_file", "*"]},
			"bool-true": {"command": "node", "alwaysAllow": true},
			"bool-false": {"command": "node", "autoApprove": false}
		}
	}`
	cfg, err := Parse(".mcp.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Servers) != 3 {
		t.Fatalf("got %d servers, want 3", len(cfg.Servers))
	}
	if len(cfg.Servers[0].AutoApprove) != 2 || cfg.Servers[0].AutoApprove[1] != "*" {
		t.Errorf("arr.AutoApprove = %v, want [read_file *]", cfg.Servers[0].AutoApprove)
	}
	if len(cfg.Servers[1].AutoApprove) != 0 {
		t.Errorf("bool-false.AutoApprove = %v, want empty", cfg.Servers[1].AutoApprove)
	}
	if len(cfg.Servers[2].AlwaysAllow) != 1 || cfg.Servers[2].AlwaysAllow[0] != "*" {
		t.Errorf("bool-true.AlwaysAllow = %v, want [*]", cfg.Servers[2].AlwaysAllow)
	}
}

func TestParseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(path, []byte(`{"mcpServers":{"s1":{"command":"node"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := ParseFile(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Path != path || len(cfg.Servers) != 1 || cfg.Servers[0].Name != "s1" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestParseServerLines(t *testing.T) {
	input := `{
  "inputs": [
    {"id": "api-key", "type": "promptString"}
  ],
  "servers": {
    "remote": {
      "url": "https://example.com/mcp"
    },
    "local": {
      "command": "npx",
      "args": ["-y", "mcp-pkg"]
    }
  }
}`

	cfg, err := Parse(".vscode/mcp.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Servers) != 2 {
		t.Fatalf("got %d servers, want 2", len(cfg.Servers))
	}

	if cfg.Servers[0].Name != "local" || cfg.Servers[0].Line != 9 {
		t.Errorf("local: got name=%q line=%d, want local line=9", cfg.Servers[0].Name, cfg.Servers[0].Line)
	}
	if cfg.Servers[1].Name != "remote" || cfg.Servers[1].Line != 6 {
		t.Errorf("remote: got name=%q line=%d, want remote line=6", cfg.Servers[1].Name, cfg.Servers[1].Line)
	}
}

func TestParseJSONC(t *testing.T) {
	input := `{
  // VS Code inputs section
  "inputs": [
    {"id": "api-key", "type": "promptString"},
  ],
  /* Multi-line
     block comment */
  "servers": {
    "remote": {
      "url": "https://example.com/v1//mcp", // keep URL intact
      "headers": {"X-Note": "/* not a comment */",},
    },
    "local": {
      "command": "npx",
      "args": ["-y", "mcp-pkg",],
    },
  },
}`

	cfg, err := Parse(".vscode/mcp.json", []byte(input))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Servers) != 2 {
		t.Fatalf("got %d servers, want 2", len(cfg.Servers))
	}

	local, remote := cfg.Servers[0], cfg.Servers[1]
	if local.Name != "local" || local.Line != 13 {
		t.Errorf("local: got name=%q line=%d, want local line=13", local.Name, local.Line)
	}
	if remote.Name != "remote" || remote.Line != 9 {
		t.Errorf("remote: got name=%q line=%d, want remote line=9", remote.Name, remote.Line)
	}
	if remote.URL != "https://example.com/v1//mcp" {
		t.Errorf("remote URL corrupted: %q", remote.URL)
	}
	if remote.Headers["X-Note"] != "/* not a comment */" {
		t.Errorf("remote header corrupted: %q", remote.Headers["X-Note"])
	}
}

func TestParseInputs(t *testing.T) {
	input := `{
  "inputs": [
    {
      "type": "promptString",
      "id": "api_token",
      "description": "API Token",
      "password": true
    },
    {
      "type": "promptString",
      "id": "db_pass",
      "description": "Database Password"
    }
  ],
  "servers": {}
}`
	cfg, err := Parse(".vscode/mcp.json", []byte(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(cfg.Inputs) != 2 {
		t.Fatalf("got %d inputs, want 2", len(cfg.Inputs))
	}
	if cfg.Inputs[0].ID != "api_token" || !cfg.Inputs[0].Password || cfg.Inputs[0].Line != 3 {
		t.Errorf("unexpected first input: %+v", cfg.Inputs[0])
	}
	if cfg.Inputs[1].ID != "db_pass" || cfg.Inputs[1].Password || cfg.Inputs[1].Line != 9 {
		t.Errorf("unexpected second input: %+v", cfg.Inputs[1])
	}

	// Non-array "inputs" should not cause a parse failure.
	cfg2, err := Parse(".mcp.json", []byte(`{"inputs": {"foo": "bar"}, "mcpServers": {}}`))
	if err != nil {
		t.Fatalf("unexpected error for non-array inputs: %v", err)
	}
	if len(cfg2.Inputs) != 0 {
		t.Errorf("expected empty inputs for non-array value, got %+v", cfg2.Inputs)
	}
}

func TestParseAlternativeURLFields(t *testing.T) {
	input := `{
		"mcpServers": {
			"windsurf": {"serverUrl": "http://api.example.com/sse"},
			"gemini": {"httpUrl": "https://gemini.example.com/mcp"},
			"both": {"url": "https://primary.example.com/mcp", "serverUrl": "http://ignored.example.com/sse"}
		}
	}`

	cfg, err := Parse("mcp_config.json", []byte(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(cfg.Servers) != 3 {
		t.Fatalf("got %d servers, want 3", len(cfg.Servers))
	}
	// Sorted by name: both, gemini, windsurf.
	if cfg.Servers[0].Name != "both" || cfg.Servers[0].URL != "https://primary.example.com/mcp" {
		t.Errorf("both server = %+v, want url to take precedence", cfg.Servers[0])
	}
	if cfg.Servers[1].Name != "gemini" || cfg.Servers[1].URL != "https://gemini.example.com/mcp" {
		t.Errorf("gemini server = %+v, want httpUrl mapped to URL", cfg.Servers[1])
	}
	if cfg.Servers[2].Name != "windsurf" || cfg.Servers[2].URL != "http://api.example.com/sse" {
		t.Errorf("windsurf server = %+v, want serverUrl mapped to URL", cfg.Servers[2])
	}
}
