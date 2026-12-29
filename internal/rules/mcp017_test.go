package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP017(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name: "relative ./scripts command flagged",
			server: parser.Server{
				Name:    "local-bin",
				Command: "./scripts/mcp-server.sh",
				Line:    4,
			},
			wantHits: 1,
		},
		{
			name: "parent ../ command flagged",
			server: parser.Server{
				Name:    "parent-bin",
				Command: "../tools/mcp",
			},
			wantHits: 1,
		},
		{
			name: "workspaceFolder command flagged",
			server: parser.Server{
				Name:    "ws-bin",
				Command: "${workspaceFolder}/bin/mcp-server",
			},
			wantHits: 1,
		},
		{
			name: "node running relative script flagged",
			server: parser.Server{
				Name:    "node-local",
				Command: "node",
				Args:    []string{"./dist/server.js"},
			},
			wantHits: 1,
		},
		{
			name: "python3 running workspaceFolder script flagged",
			server: parser.Server{
				Name:    "py-local",
				Command: "python3",
				Args:    []string{"-u", "${workspaceFolder}/mcp/server.py"},
			},
			wantHits: 1,
		},
		{
			name: "npx with relative data directory allowed",
			server: parser.Server{
				Name:    "fs",
				Command: "npx",
				Args:    []string{"-y", "@modelcontextprotocol/server-filesystem@0.6.2", "./workspace"},
			},
			wantHits: 0,
		},
		{
			name: "absolute system binary allowed",
			server: parser.Server{
				Name:    "abs",
				Command: "/usr/local/bin/mcp-server",
				Args:    []string{"--config", "./config.json"},
			},
			wantHits: 0,
		},
		{
			name: "python3 -m module allowed",
			server: parser.Server{
				Name:    "py-mod",
				Command: "python3",
				Args:    []string{"-m", "mcp_server", "./data"},
			},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP017{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			for _, f := range got {
				if f.RuleID != "MCP017" || f.Severity != SeverityWarning {
					t.Errorf("unexpected finding metadata: %+v", f)
				}
			}
		})
	}
}
