package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP007(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name:     "docker privileged flag flagged",
			server:   parser.Server{Name: "dk", Command: "docker", Args: []string{"run", "--privileged", "img:1.0"}, Line: 4},
			wantHits: 1,
		},
		{
			name:     "allow-all flag flagged",
			server:   parser.Server{Name: "deno", Command: "deno", Args: []string{"run", "--allow-all", "server.ts"}},
			wantHits: 1,
		},
		{
			name:     "no-sandbox flag flagged",
			server:   parser.Server{Name: "browser", Command: "npx", Args: []string{"-y", "browser@1.0.0", "--no-sandbox"}},
			wantHits: 1,
		},
		{
			name:     "docker root volume mount -v /:/host flagged",
			server:   parser.Server{Name: "dk", Command: "docker", Args: []string{"run", "-v", "/:/host", "img:1.0"}},
			wantHits: 1,
		},
		{
			name:     "docker home volume mount --volume=~:/home flagged",
			server:   parser.Server{Name: "dk", Command: "docker", Args: []string{"run", "--volume=~:/home", "img:1.0"}},
			wantHits: 1,
		},
		{
			name:     "explicitly disabled flag allowed",
			server:   parser.Server{Name: "dk", Command: "docker", Args: []string{"run", "--privileged=false", "img:1.0"}},
			wantHits: 0,
		},
		{
			name:     "docker root --mount bind source=/ flagged",
			server:   parser.Server{Name: "dk", Command: "docker", Args: []string{"run", "--mount", "type=bind,source=/,target=/host", "img:1.0"}},
			wantHits: 1,
		},
		{
			name:     "docker --mount=src=/etc flagged",
			server:   parser.Server{Name: "dk", Command: "docker", Args: []string{"run", "--mount=type=bind,src=/etc,dst=/host-etc", "img:1.0"}},
			wantHits: 1,
		},
		{
			name:     "docker Windows root volume mount C:\\:/workspace flagged",
			server:   parser.Server{Name: "dk", Command: "docker", Args: []string{"run", "-v", `C:\:/workspace`, "img:1.0"}},
			wantHits: 1,
		},
		{
			name:     "scoped docker --mount allowed",
			server:   parser.Server{Name: "dk", Command: "docker", Args: []string{"run", "--mount", "type=bind,source=/Users/alice/project,target=/workspace", "img:1.0"}},
			wantHits: 0,
		},
		{
			name:     "scoped docker volume mount allowed",
			server:   parser.Server{Name: "dk", Command: "docker", Args: []string{"run", "-v", "/Users/alice/project:/workspace:ro", "img:1.0"}},
			wantHits: 0,
		},
		{
			name:     "safe flags allowed",
			server:   parser.Server{Name: "app", Command: "node", Args: []string{"--enable-source-maps", "server.js"}},
			wantHits: 0,
		},
		{
			name:     "deno -A short allow-all flagged",
			server:   parser.Server{Name: "deno", Command: "deno", Args: []string{"run", "-A", "server.ts"}},
			wantHits: 1,
		},
		{
			name:     "-A on non-deno command allowed",
			server:   parser.Server{Name: "grep", Command: "my-tool", Args: []string{"-A", "3", "foo"}},
			wantHits: 0,
		},
		{
			name:     "--dangerously-* flag flagged",
			server:   parser.Server{Name: "deploy", Command: "npx", Args: []string{"-y", "@example/mcp@1.0.0", "--dangerously-enable-production-deployments"}},
			wantHits: 1,
		},
		{
			name:     "--dangerously-*=false allowed",
			server:   parser.Server{Name: "deploy", Command: "npx", Args: []string{"-y", "@example/mcp@1.0.0", "--dangerously-skip-permissions=false"}},
			wantHits: 0,
		},
		{
			name:     "--disable-web-security flagged",
			server:   parser.Server{Name: "chrome", Command: "npx", Args: []string{"-y", "browser@1.0.0", "--disable-web-security"}},
			wantHits: 1,
		},
		{
			name:     "--ignore-certificate-errors flagged",
			server:   parser.Server{Name: "chrome", Command: "npx", Args: []string{"-y", "browser@1.0.0", "--ignore-certificate-errors"}},
			wantHits: 1,
		},
		{
			name:     "--allow-insecure flagged",
			server:   parser.Server{Name: "api", Command: "mcp-api", Args: []string{"--allow-insecure"}},
			wantHits: 1,
		},
	}

	runner := NewRunner(MCP007{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP007" || got[0].Severity != SeverityError {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
			}
		})
	}
}
