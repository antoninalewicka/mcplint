package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP016(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name: "wildcard autoApprove flagged",
			server: parser.Server{
				Name:        "fs",
				Command:     "npx",
				AutoApprove: parser.ApprovalList{"*"},
				Line:        4,
			},
			wantHits: 1,
		},
		{
			name: "glob pattern in alwaysAllow flagged",
			server: parser.Server{
				Name:        "git",
				Command:     "uvx",
				AlwaysAllow: parser.ApprovalList{"git_*"},
			},
			wantHits: 1,
		},
		{
			name: "all keyword in autoApprove flagged",
			server: parser.Server{
				Name:        "db",
				Command:     "mcp-db",
				AutoApprove: parser.ApprovalList{"ALL"},
			},
			wantHits: 1,
		},
		{
			name: "both autoApprove and alwaysAllow wildcards report two findings",
			server: parser.Server{
				Name:        "both",
				Command:     "mcp-db",
				AutoApprove: parser.ApprovalList{"*"},
				AlwaysAllow: parser.ApprovalList{"*"},
			},
			wantHits: 2,
		},
		{
			name: "explicit tool names allowed",
			server: parser.Server{
				Name:        "safe",
				Command:     "npx",
				AutoApprove: parser.ApprovalList{"read_file", "list_directory"},
				AlwaysAllow: parser.ApprovalList{"get_status"},
			},
			wantHits: 0,
		},
		{
			name: "empty approval lists allowed",
			server: parser.Server{
				Name:    "default",
				Command: "npx",
			},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP016{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			for _, f := range got {
				if f.RuleID != "MCP016" || f.Severity != SeverityWarning {
					t.Errorf("unexpected finding metadata: %+v", f)
				}
			}
		})
	}
}
