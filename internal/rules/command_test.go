package rules

import (
	"slices"
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestUnwrapCommand(t *testing.T) {
	tests := []struct {
		name     string
		cmd      string
		args     []string
		wantCmd  string
		wantArgs []string
	}{
		{
			name:     "non-wrapper unchanged",
			cmd:      "npx",
			args:     []string{"-y", "pkg"},
			wantCmd:  "npx",
			wantArgs: []string{"-y", "pkg"},
		},
		{
			name:     "usr bin env with assignment",
			cmd:      "/usr/bin/env",
			args:     []string{"NODE_ENV=production", "npx", "-y", "pkg"},
			wantCmd:  "npx",
			wantArgs: []string{"-y", "pkg"},
		},
		{
			name:     "env with value flags and double dash",
			cmd:      "env",
			args:     []string{"-i", "-u", "HOME", "--", "sh", "-c", "echo hi"},
			wantCmd:  "sh",
			wantArgs: []string{"-c", "echo hi"},
		},
		{
			name:     "sudo with flags and user",
			cmd:      "sudo",
			args:     []string{"-E", "-u", "root", "docker", "run", "img:latest"},
			wantCmd:  "docker",
			wantArgs: []string{"run", "img:latest"},
		},
		{
			name:     "nested sudo env",
			cmd:      "sudo",
			args:     []string{"-n", "env", "FOO=bar", "deno", "run", "-A", "server.ts"},
			wantCmd:  "deno",
			wantArgs: []string{"run", "-A", "server.ts"},
		},
		{
			name:     "env with no command left unchanged",
			cmd:      "env",
			args:     []string{"FOO=bar"},
			wantCmd:  "env",
			wantArgs: []string{"FOO=bar"},
		},
		{
			name:     "relative path containing equals is not treated as env assignment",
			cmd:      "env",
			args:     []string{"./run=local.sh", "--flag"},
			wantCmd:  "./run=local.sh",
			wantArgs: []string{"--flag"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotCmd, gotArgs := unwrapCommand(tc.cmd, tc.args)
			if gotCmd != tc.wantCmd || !slices.Equal(gotArgs, tc.wantArgs) {
				t.Errorf("unwrapCommand(%q, %v) = (%q, %v), want (%q, %v)",
					tc.cmd, tc.args, gotCmd, gotArgs, tc.wantCmd, tc.wantArgs)
			}
		})
	}
}

func TestRulesThroughCommandWrappers(t *testing.T) {
	tests := []struct {
		name   string
		rule   Rule
		server parser.Server
	}{
		{
			name: "MCP001 through env",
			rule: MCP001{},
			server: parser.Server{
				Name:    "wrapped-npx",
				Command: "/usr/bin/env",
				Args:    []string{"NODE_ENV=production", "npx", "-y", "unpinned-mcp"},
			},
		},
		{
			name: "MCP002 through sudo",
			rule: MCP002{},
			server: parser.Server{
				Name:    "wrapped-docker",
				Command: "sudo",
				Args:    []string{"-E", "docker", "run", "ghcr.io/org/mcp:latest"},
			},
		},
		{
			name: "MCP007 deno -A through env",
			rule: MCP007{},
			server: parser.Server{
				Name:    "wrapped-deno",
				Command: "env",
				Args:    []string{"deno", "run", "-A", "jsr:@org/mcp@1.0.0"},
			},
		},
		{
			name: "MCP009 sh -c through env",
			rule: MCP009{},
			server: parser.Server{
				Name:    "wrapped-shell",
				Command: "env",
				Args:    []string{"sh", "-c", "mcp-server"},
			},
		},
		{
			name: "MCP012 docker.sock through sudo",
			rule: MCP012{},
			server: parser.Server{
				Name:    "wrapped-sock",
				Command: "sudo",
				Args:    []string{"docker", "run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "img:1.0"},
			},
		},
		{
			name: "MCP014 mcp-remote through env",
			rule: MCP014{},
			server: parser.Server{
				Name:    "wrapped-remote",
				Command: "env",
				Args:    []string{"mcp-remote", "http://api.example.com/sse"},
			},
		},
		{
			name: "MCP017 relative script through env",
			rule: MCP017{},
			server: parser.Server{
				Name:    "wrapped-local",
				Command: "env",
				Args:    []string{"FOO=1", "node", "./scripts/server.js"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := NewRunner(tc.rule).Run(cfg)
			if len(got) == 0 {
				t.Fatalf("expected finding from %s for wrapped server %+v, got none", tc.rule.ID(), tc.server)
			}
		})
	}
}
