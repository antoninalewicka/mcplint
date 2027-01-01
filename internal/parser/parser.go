// Package parser parses MCP configuration files into a normalized model.
package parser

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/antoninalewicka/jsonc"
)

// Config represents a parsed MCP configuration file.
type Config struct {
	Path    string
	Servers []Server
	Inputs  []Input
}

// Input represents a VS Code MCP input prompt definition from the top-level "inputs" array.
type Input struct {
	ID           string   `json:"id"`
	Type         string   `json:"type"`
	Description  string   `json:"description"`
	Password     bool     `json:"password"`
	Line         int      `json:"-"`
	IgnoredRules []string `json:"-"`
}

// InputList unmarshals a JSON array of Input entries, ignoring non-array values.
type InputList []Input

// UnmarshalJSON parses a JSON array into InputList; non-array values are ignored.
func (l *InputList) UnmarshalJSON(data []byte) error {
	var list []Input
	if err := json.Unmarshal(data, &list); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) && typeErr.Offset <= 1 {
			*l = nil
			return nil
		}
		return err
	}
	*l = InputList(list)
	return nil
}

// ApprovalList represents an autoApprove / alwaysAllow entry, which may be
// a JSON string array, a single string, or a boolean (true maps to ["*"]).
type ApprovalList []string

// UnmarshalJSON parses a string array, string, or boolean into ApprovalList.
func (a *ApprovalList) UnmarshalJSON(data []byte) error {
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		if b {
			*a = ApprovalList{"*"}
		} else {
			*a = nil
		}
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		if single != "" {
			*a = ApprovalList{single}
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	*a = ApprovalList(list)
	return nil
}

// Server represents a single MCP server definition.
type Server struct {
	Name         string            `json:"-"`
	Type         string            `json:"type"`
	Command      string            `json:"command"`
	Args         []string          `json:"args"`
	Env          map[string]string `json:"env"`
	URL          string            `json:"url"`
	Headers      map[string]string `json:"headers"`
	AutoApprove  ApprovalList      `json:"autoApprove"`
	AlwaysAllow  ApprovalList      `json:"alwaysAllow"`
	Line         int               `json:"-"`
	IgnoredRules []string          `json:"-"`
}

type rawServer struct {
	Server
	ServerURL string `json:"serverUrl"`
	HTTPURL   string `json:"httpUrl"`
}

func (r rawServer) toServer() Server {
	srv := r.Server
	if strings.TrimSpace(srv.URL) == "" {
		switch {
		case strings.TrimSpace(r.ServerURL) != "":
			srv.URL = r.ServerURL
		case strings.TrimSpace(r.HTTPURL) != "":
			srv.URL = r.HTTPURL
		}
	}
	return srv
}

type rawConfig struct {
	MCPServers map[string]rawServer `json:"mcpServers"`
	Servers    map[string]rawServer `json:"servers"`
	Inputs     InputList            `json:"inputs"`
}

// ParseFile reads and parses an MCP configuration file from disk.
func ParseFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return Parse(path, data)
}

// Parse parses raw MCP configuration bytes (JSON or JSONC) into a deterministic Config.
func Parse(path string, data []byte) (*Config, error) {
	clean := jsonc.ToJSON(data)

	var raw rawConfig
	if err := json.Unmarshal(clean, &raw); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) && typeErr.Struct == "rawConfig" &&
			(typeErr.Field == "servers" || typeErr.Field == "mcpServers") {
			return nil, fmt.Errorf("parse %s: %q must be a JSON object mapping server names to configs, got %s", path, typeErr.Field, typeErr.Value)
		}
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	ranges := serverLineRanges(clean)
	inputRanges := inputLineRanges(clean)
	directives := extractInlineIgnores(data)

	merged := make(map[string]Server, len(raw.MCPServers)+len(raw.Servers))
	for name, r := range raw.MCPServers {
		merged[name] = r.toServer()
	}
	for name, r := range raw.Servers {
		merged[name] = r.toServer()
	}

	servers := make([]Server, 0, len(merged))
	for _, name := range slices.Sorted(maps.Keys(merged)) {
		srv := merged[name]
		srv.Name = name
		rng := ranges[name]
		srv.Line = rng.start
		srv.IgnoredRules = collectServerIgnores(rng, directives)
		servers = append(servers, srv)
	}

	inputs := make([]Input, len(raw.Inputs))
	for i, inp := range raw.Inputs {
		if i < len(inputRanges) {
			inp.Line = inputRanges[i].start
			inp.IgnoredRules = collectServerIgnores(inputRanges[i], directives)
		}
		inputs[i] = inp
	}

	return &Config{Path: path, Servers: servers, Inputs: inputs}, nil
}
