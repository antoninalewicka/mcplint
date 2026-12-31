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
		{
			name:     "pnpm dlx unpinned package",
			server:   parser.Server{Name: "pnpm", Command: "pnpm", Args: []string{"dlx", "@modelcontextprotocol/server-filesystem"}},
			wantHits: 1,
		},
		{
			name:     "pnpm dlx pinned package",
			server:   parser.Server{Name: "pnpm", Command: "pnpm", Args: []string{"dlx", "@modelcontextprotocol/server-filesystem@0.6.2"}},
			wantHits: 0,
		},
		{
			name:     "yarn dlx unpinned package",
			server:   parser.Server{Name: "yarn", Command: "yarn", Args: []string{"dlx", "mcp-server"}},
			wantHits: 1,
		},
		{
			name:     "yarn dlx pinned package",
			server:   parser.Server{Name: "yarn", Command: "yarn", Args: []string{"dlx", "mcp-server@1.2.3"}},
			wantHits: 0,
		},
		{
			name:     "pipx run unpinned package",
			server:   parser.Server{Name: "pipx", Command: "pipx", Args: []string{"run", "mcp-server-git"}},
			wantHits: 1,
		},
		{
			name:     "pipx run pinned via --spec",
			server:   parser.Server{Name: "pipx", Command: "pipx", Args: []string{"run", "--spec", "mcp-server-git==0.6.1", "mcp-server-git"}},
			wantHits: 0,
		},
		{
			name:     "go run @latest is unpinned",
			server:   parser.Server{Name: "go", Command: "go", Args: []string{"run", "github.com/org/mcp-server@latest"}},
			wantHits: 1,
		},
		{
			name:     "go run exact semver is pinned",
			server:   parser.Server{Name: "go", Command: "go", Args: []string{"run", "github.com/org/mcp-server@v1.4.2"}},
			wantHits: 0,
		},
		{
			name:     "go run local file ignored",
			server:   parser.Server{Name: "go-local", Command: "go", Args: []string{"run", "./cmd/mcp"}},
			wantHits: 0,
		},
		{
			name:     "deno run unpinned https URL",
			server:   parser.Server{Name: "deno-url", Command: "deno", Args: []string{"run", "--allow-net", "https://example.com/mcp/server.ts"}},
			wantHits: 1,
		},
		{
			name:     "deno run versioned https URL pinned",
			server:   parser.Server{Name: "deno-url-pin", Command: "deno", Args: []string{"run", "--allow-net", "https://deno.land/x/mcp@1.2.3/mod.ts"}},
			wantHits: 0,
		},
		{
			name:     "deno run unpinned npm specifier",
			server:   parser.Server{Name: "deno-npm", Command: "deno", Args: []string{"run", "npm:@modelcontextprotocol/server-filesystem"}},
			wantHits: 1,
		},
		{
			name:     "deno run pinned jsr specifier",
			server:   parser.Server{Name: "deno-jsr", Command: "deno", Args: []string{"run", "jsr:@std/http@1.0.0"}},
			wantHits: 0,
		},
		{
			name:     "deno run local script ignored",
			server:   parser.Server{Name: "deno-local", Command: "deno", Args: []string{"run", "server.ts"}},
			wantHits: 0,
		},
		{
			name:     "dnx unpinned flagged",
			server:   parser.Server{Name: "dnx-unpinned", Command: "dnx", Args: []string{"-y", "Azure.Mcp"}},
			wantHits: 1,
		},
		{
			name:     "dnx pinned allowed",
			server:   parser.Server{Name: "dnx-pinned", Command: "dnx", Args: []string{"-y", "Azure.Mcp@1.2.3"}},
			wantHits: 0,
		},
		{
			name:     "dotnet dnx unpinned with source flag flagged",
			server:   parser.Server{Name: "dotnet-dnx", Command: "dotnet", Args: []string{"dnx", "--source", "https://api.nuget.org/v3/index.json", "My.Mcp.Server"}},
			wantHits: 1,
		},
		{
			name:     "uv tool run unpinned flagged",
			server:   parser.Server{Name: "uv-tool", Command: "uv", Args: []string{"tool", "run", "mcp-server-git"}},
			wantHits: 1,
		},
		{
			name:     "uv tool run pinned allowed",
			server:   parser.Server{Name: "uv-tool-ok", Command: "uv", Args: []string{"tool", "run", "--from", "mcp-server-git==1.0.0", "mcp-server-git"}},
			wantHits: 0,
		},
		{
			name:     "pnpx unpinned flagged",
			server:   parser.Server{Name: "pnpx-unpinned", Command: "pnpx", Args: []string{"@example/mcp-server"}},
			wantHits: 1,
		},
		{
			name:     "pnpx pinned allowed",
			server:   parser.Server{Name: "pnpx-pinned", Command: "pnpx", Args: []string{"@example/mcp-server@1.4.0"}},
			wantHits: 0,
		},
		{
			name:     "bun x unpinned flagged",
			server:   parser.Server{Name: "bunx-space", Command: "bun", Args: []string{"x", "@example/mcp"}},
			wantHits: 1,
		},
		{
			name:     "bun x pinned allowed",
			server:   parser.Server{Name: "bunx-space-ok", Command: "bun", Args: []string{"x", "@example/mcp@2.0.1"}},
			wantHits: 0,
		},
		{
			name:     "npm exec unpinned flagged",
			server:   parser.Server{Name: "npm-exec", Command: "npm", Args: []string{"exec", "-y", "--", "@example/mcp"}},
			wantHits: 1,
		},
		{
			name:     "npm exec pinned allowed",
			server:   parser.Server{Name: "npm-exec-ok", Command: "npm", Args: []string{"exec", "-y", "--package=@example/mcp@1.2.3", "--", "mcp"}},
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
