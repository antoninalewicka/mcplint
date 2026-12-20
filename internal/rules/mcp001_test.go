package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP001(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name:     "npx unpinned scoped package",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-filesystem", "/tmp"}, Line: 4},
			wantHits: 1,
		},
		{
			name:     "npx latest tag is not pinned",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "mcp-server@latest"}},
			wantHits: 1,
		},
		{
			name:     "npx caret range is not pinned",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "mcp-server@^1.2.0"}},
			wantHits: 1,
		},
		{
			name:     "npx pinned scoped package",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/tmp"}},
			wantHits: 0,
		},
		{
			name:     "uvx unpinned package",
			server:   parser.Server{Name: "git", Command: "uvx", Args: []string{"mcp-server-git"}},
			wantHits: 1,
		},
		{
			name:     "uvx pinned with ==",
			server:   parser.Server{Name: "git", Command: "uvx", Args: []string{"mcp-server-git==0.6.1"}},
			wantHits: 0,
		},
		{
			name:     "uvx pinned via --from",
			server:   parser.Server{Name: "git", Command: "/opt/homebrew/bin/uvx", Args: []string{"--from", "mcp-server-git==0.6.1", "mcp-server-git"}},
			wantHits: 0,
		},
		{
			name:     "bunx unpinned package",
			server:   parser.Server{Name: "bun", Command: "bunx", Args: []string{"mcp-tool"}},
			wantHits: 1,
		},
		{
			name:     "bunx pinned package",
			server:   parser.Server{Name: "bun", Command: "bunx", Args: []string{"mcp-tool@1.0.0"}},
			wantHits: 0,
		},
		{
			name:     "non-runner command ignored",
			server:   parser.Server{Name: "node", Command: "node", Args: []string{"server.js"}},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP001{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP001" || got[0].Severity != SeverityError {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
			}
		})
	}
}
