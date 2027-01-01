package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP002(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name:     "docker run untagged image",
			server:   parser.Server{Name: "gh", Command: "docker", Args: []string{"run", "-i", "--rm", "ghcr.io/github/github-mcp-server"}, Line: 5},
			wantHits: 1,
		},
		{
			name:     "docker run latest tag",
			server:   parser.Server{Name: "gh", Command: "docker", Args: []string{"run", "-i", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server:latest"}},
			wantHits: 1,
		},
		{
			name:     "docker run registry with port and no tag",
			server:   parser.Server{Name: "priv", Command: "docker", Args: []string{"run", "--rm", "localhost:5000/mcp/server"}},
			wantHits: 1,
		},
		{
			name:     "docker run pinned version tag",
			server:   parser.Server{Name: "gh", Command: "docker", Args: []string{"run", "-i", "--rm", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server:v0.4.0"}},
			wantHits: 0,
		},
		{
			name:     "docker run pinned sha256 digest",
			server:   parser.Server{Name: "gh", Command: "docker", Args: []string{"run", "-i", "ghcr.io/github/github-mcp-server@sha256:abcdef123456"}},
			wantHits: 0,
		},
		{
			name:     "podman run latest tag",
			server:   parser.Server{Name: "pm", Command: "/opt/homebrew/bin/podman", Args: []string{"run", "--rm", "mcp/sqlite:LATEST"}},
			wantHits: 1,
		},
		{
			name:     "docker global --context flag before run",
			server:   parser.Server{Name: "ctx", Command: "docker", Args: []string{"--context", "prod", "run", "--rm", "ghcr.io/org/mcp:latest"}},
			wantHits: 1,
		},
		{
			name:     "docker global -H host flag before run",
			server:   parser.Server{Name: "host", Command: "docker", Args: []string{"-H", "tcp://10.0.0.5:2375", "run", "ghcr.io/org/mcp"}},
			wantHits: 1,
		},
		{
			name:     "docker non-run subcommand ignored",
			server:   parser.Server{Name: "exec", Command: "docker", Args: []string{"exec", "-i", "my-container", "mcp"}},
			wantHits: 0,
		},
		{
			name:     "non-container command ignored",
			server:   parser.Server{Name: "npx", Command: "npx", Args: []string{"-y", "pkg"}},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP002{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP002" || got[0].Severity != SeverityError {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
			}
		})
	}
}
