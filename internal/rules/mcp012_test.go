package rules

import (
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP012(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name: "docker.sock bind mount flagged",
			server: parser.Server{
				Name:    "dind",
				Command: "docker",
				Args:    []string{"run", "-v", "/var/run/docker.sock:/var/run/docker.sock", "ghcr.io/example/mcp:1.0.0"},
				Line:    4,
			},
			wantHits: 1,
		},
		{
			name: "ssh directory mount via --mount flagged",
			server: parser.Server{
				Name:    "git",
				Command: "docker",
				Args:    []string{"run", "--mount", "type=bind,source=~/.ssh,target=/root/.ssh", "ghcr.io/example/mcp:1.0.0"},
			},
			wantHits: 1,
		},
		{
			name: "aws credentials mount with $HOME flagged",
			server: parser.Server{
				Name:    "cloud",
				Command: "podman",
				Args:    []string{"run", "--volume=$HOME/.aws:/root/.aws:ro", "ghcr.io/example/mcp:1.0.0"},
			},
			wantHits: 1,
		},
		{
			name: "kubeconfig subpath mount flagged",
			server: parser.Server{
				Name:    "k8s",
				Command: "docker",
				Args:    []string{"run", "-v", "/home/dev/.kube/config:/root/.kube/config", "ghcr.io/example/mcp:1.0.0"},
			},
			wantHits: 1,
		},
		{
			name: "host network and pid namespaces flagged",
			server: parser.Server{
				Name:    "net",
				Command: "docker",
				Args:    []string{"run", "--network=host", "--pid", "host", "ghcr.io/example/mcp:1.0.0"},
			},
			wantHits: 2,
		},
		{
			name: "dangerous cap-add SYS_ADMIN flagged",
			server: parser.Server{
				Name:    "cap",
				Command: "docker",
				Args:    []string{"run", "--cap-add=SYS_ADMIN", "ghcr.io/example/mcp:1.0.0"},
			},
			wantHits: 1,
		},
		{
			name: "seccomp unconfined flagged",
			server: parser.Server{
				Name:    "sec",
				Command: "docker",
				Args:    []string{"run", "--security-opt", "seccomp=unconfined", "ghcr.io/example/mcp:1.0.0"},
			},
			wantHits: 1,
		},
		{
			name: "root user flag -u 0:0 flagged",
			server: parser.Server{
				Name:    "root",
				Command: "docker",
				Args:    []string{"run", "-u", "0:0", "ghcr.io/example/mcp:1.0.0"},
			},
			wantHits: 1,
		},
		{
			name: "root user flag --user=root flagged",
			server: parser.Server{
				Name:    "root",
				Command: "docker",
				Args:    []string{"run", "--user=root", "ghcr.io/example/mcp:1.0.0"},
			},
			wantHits: 1,
		},
		{
			name: "non-root user and project volume allowed",
			server: parser.Server{
				Name:    "safe",
				Command: "docker",
				Args:    []string{"run", "--user=1000:1000", "--network=none", "-v", "./workspace:/workspace:ro", "ghcr.io/example/mcp:1.0.0"},
			},
			wantHits: 0,
		},
		{
			name: "non-container command ignored",
			server: parser.Server{
				Name:    "cli",
				Command: "npx",
				Args:    []string{"-y", "@example/mcp@1.0.0", "-u", "root"},
			},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP012{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			for _, f := range got {
				if f.RuleID != "MCP012" || f.Severity != SeverityError {
					t.Errorf("unexpected finding metadata: %+v", f)
				}
			}
		})
	}
}
