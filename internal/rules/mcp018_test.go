package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP018(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantHits int
		wantLine int
	}{
		{
			name: "secret promptString missing password true flagged",
			input: `{
  "inputs": [
    {
      "type": "promptString",
      "id": "github_token",
      "description": "GitHub Personal Access Token"
    }
  ],
  "servers": {}
}`,
			wantHits: 1,
			wantLine: 3,
		},
		{
			name: "secret description with generic id flagged",
			input: `{
  "inputs": [
    {
      "type": "promptString",
      "id": "openai",
      "description": "Enter your OpenAI API key",
      "password": false
    }
  ]
}`,
			wantHits: 1,
			wantLine: 3,
		},
		{
			name: "secret promptString with password true allowed",
			input: `{
  "inputs": [
    {
      "type": "promptString",
      "id": "github_token",
      "description": "GitHub Personal Access Token",
      "password": true
    }
  ]
}`,
			wantHits: 0,
		},
		{
			name: "non-secret promptString allowed",
			input: `{
  "inputs": [
    {
      "type": "promptString",
      "id": "workspace_dir",
      "description": "Project workspace directory"
    }
  ]
}`,
			wantHits: 0,
		},
		{
			name: "pickString input allowed",
			input: `{
  "inputs": [
    {
      "type": "pickString",
      "id": "auth_mode",
      "description": "Authentication mode"
    }
  ]
}`,
			wantHits: 0,
		},
		{
			name: "path suffix secret prompt allowed",
			input: `{
  "inputs": [
    {
      "type": "promptString",
      "id": "credentials_path",
      "description": "Credentials file"
    }
  ]
}`,
			wantHits: 0,
		},
		{
			name: "inline ignore suppresses MCP018 on input",
			input: `{
  "inputs": [
    // mcplint ignore=MCP018
    {
      "type": "promptString",
      "id": "api_key",
      "description": "Public demo key"
    }
  ]
}`,
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP018{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parser.Parse(".vscode/mcp.json", []byte(tc.input))
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP018" || got[0].Severity != SeverityWarning {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
				if got[0].Line != tc.wantLine {
					t.Errorf("Line = %d, want %d", got[0].Line, tc.wantLine)
				}
			}
		})
	}
}
