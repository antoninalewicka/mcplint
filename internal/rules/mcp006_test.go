package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP006(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name:     "root filesystem path flagged",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/"}, Line: 4},
			wantHits: 1,
		},
		{
			name:     "tilde home directory flagged",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "fs@1.0.0", "~/"}},
			wantHits: 1,
		},
		{
			name:     "$HOME variable flagged",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "fs@1.0.0", "$HOME"}},
			wantHits: 1,
		},
		{
			name:     "Windows C drive root flagged",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "fs@1.0.0", `C:\`}},
			wantHits: 1,
		},
		{
			name:     "flag with broad path value flagged",
			server:   parser.Server{Name: "fs", Command: "mcp-fs", Args: []string{"--root=/etc"}},
			wantHits: 1,
		},
		{
			name:     "scoped workspace path allowed",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "fs@1.0.0", "/Users/alice/projects/mcplint"}},
			wantHits: 0,
		},
		{
			name:     "scoped tilde subpath allowed",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "fs@1.0.0", "~/projects/mcplint"}},
			wantHits: 0,
		},
		{
			name:     "scoped Windows path allowed",
			server:   parser.Server{Name: "fs", Command: "npx", Args: []string{"-y", "fs@1.0.0", `C:\Users\alice\repo`}},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP006{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP006" || got[0].Severity != SeverityError {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
			}
		})
	}
}
