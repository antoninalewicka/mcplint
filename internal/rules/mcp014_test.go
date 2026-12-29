package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP014(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name: "npx mcp-remote with --allow-http on remote URL flagged",
			server: parser.Server{
				Name:    "remote",
				Command: "npx",
				Args:    []string{"-y", "mcp-remote@0.1.16", "http://mcp.example.com/sse", "--allow-http"},
				Line:    4,
			},
			wantHits: 1,
		},
		{
			name: "direct mcp-remote with remote http URL flagged",
			server: parser.Server{
				Name:    "remote",
				Command: "mcp-remote",
				Args:    []string{"http://mcp.example.com/sse"},
			},
			wantHits: 1,
		},
		{
			name: "mcp-remote with --allow-http on localhost allowed",
			server: parser.Server{
				Name:    "local-dev",
				Command: "npx",
				Args:    []string{"-y", "mcp-remote@0.1.16", "http://localhost:3000/mcp", "--allow-http"},
			},
			wantHits: 0,
		},
		{
			name: "vulnerable mcp-remote 0.1.15 pin flagged",
			server: parser.Server{
				Name:    "old",
				Command: "npx",
				Args:    []string{"-y", "mcp-remote@0.1.15", "https://mcp.example.com/sse"},
			},
			wantHits: 1,
		},
		{
			name: "vulnerable mcp-remote 0.0.18 pin flagged",
			server: parser.Server{
				Name:    "older",
				Command: "bunx",
				Args:    []string{"mcp-remote@0.0.18", "https://mcp.example.com/sse"},
			},
			wantHits: 1,
		},
		{
			name: "vulnerable pin plus --allow-http reports both findings",
			server: parser.Server{
				Name:    "both",
				Command: "npx",
				Args:    []string{"-y", "mcp-remote@0.1.14", "http://mcp.example.com/sse", "--allow-http"},
			},
			wantHits: 2,
		},
		{
			name: "patched mcp-remote 0.1.16 with https allowed",
			server: parser.Server{
				Name:    "safe",
				Command: "npx",
				Args:    []string{"-y", "mcp-remote@0.1.16", "https://mcp.example.com/sse"},
			},
			wantHits: 0,
		},
		{
			name: "unrelated server ignored",
			server: parser.Server{
				Name:    "other",
				Command: "npx",
				Args:    []string{"-y", "@modelcontextprotocol/server-filesystem@0.6.2", "./workspace"},
			},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP014{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			for _, f := range got {
				if f.RuleID != "MCP014" || f.Severity != SeverityError {
					t.Errorf("unexpected finding metadata: %+v", f)
				}
			}
		})
	}
}
