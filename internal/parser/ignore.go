package parser

import (
	"bytes"
	"slices"
	"strings"
)

type lineDirective struct {
	rules      []string
	standalone bool
}

// extractInlineIgnores scans raw JSONC bytes for `// mcplint ignore=RULE1,RULE2` comments
// outside of JSON string literals and block comments.
func extractInlineIgnores(data []byte) map[int]lineDirective {
	directives := make(map[int]lineDirective)
	inBlockComment := false

	for idx, rawLine := range bytes.Split(data, []byte{'\n'}) {
		lineNum := idx + 1
		comment, standalone, nextBlock := findLineComment(rawLine, inBlockComment)
		inBlockComment = nextBlock
		if comment == "" {
			continue
		}
		if rules := parseIgnoreDirective(comment); len(rules) > 0 {
			directives[lineNum] = lineDirective{
				rules:      rules,
				standalone: standalone,
			}
		}
	}
	return directives
}

// findLineComment returns the text after a `//` comment on a single line (if any),
// whether only whitespace preceded the comment, and whether a `/*` block comment remains open.
func findLineComment(line []byte, inBlock bool) (comment string, standalone bool, outBlock bool) {
	inString := false
	escaped := false
	hasCodeBefore := false

	for i := 0; i < len(line); i++ {
		ch := line[i]

		if inBlock {
			if ch == '*' && i+1 < len(line) && line[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}

		if inString {
			if escaped {
				escaped = false
				continue
			}
			switch ch {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		}

		switch ch {
		case '"':
			inString = true
			hasCodeBefore = true
		case '/':
			if i+1 < len(line) && line[i+1] == '/' {
				return string(line[i+2:]), !hasCodeBefore, false
			}
			if i+1 < len(line) && line[i+1] == '*' {
				inBlock = true
				i++
				continue
			}
			hasCodeBefore = true
		case ' ', '\t', '\r':
			// whitespace does not count as code before comment
		default:
			hasCodeBefore = true
		}
	}

	return "", false, inBlock
}

// parseIgnoreDirective parses `mcplint ignore=MCP001,MCP004` (with optional trailing reason).
func parseIgnoreDirective(comment string) []string {
	text := strings.TrimSpace(comment)
	if len(text) < len("mcplint") || !strings.EqualFold(text[:len("mcplint")], "mcplint") {
		return nil
	}
	rest := strings.TrimSpace(text[len("mcplint"):])
	if len(rest) == 0 || len(rest) == len(text)-len("mcplint") {
		// Require whitespace between `mcplint` and `ignore`.
		return nil
	}
	if len(rest) < len("ignore") || !strings.EqualFold(rest[:len("ignore")], "ignore") {
		return nil
	}
	rest = strings.TrimSpace(rest[len("ignore"):])
	if !strings.HasPrefix(rest, "=") {
		return nil
	}
	rest = strings.TrimSpace(rest[1:])
	if rest == "" {
		return nil
	}

	// Stop before an optional reason separator like `-- reason` or whitespace after the rule list.
	if before, _, ok := strings.Cut(rest, "--"); ok {
		rest = strings.TrimSpace(before)
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return nil
	}

	// Allow spaces after commas (e.g. `MCP001, MCP004`), stopping once a token is no longer part of the list.
	var listPart strings.Builder
	for i, f := range fields {
		if i == 0 {
			listPart.WriteString(f)
			continue
		}
		prev := fields[i-1]
		if strings.HasSuffix(prev, ",") || strings.HasPrefix(f, ",") {
			listPart.WriteString(f)
		} else {
			break
		}
	}

	var rules []string
	for _, raw := range strings.Split(listPart.String(), ",") {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" {
			continue
		}
		if id == "ALL" {
			id = "*"
		}
		rules = append(rules, id)
	}
	return rules
}

func collectServerIgnores(rng lineRange, directives map[int]lineDirective) []string {
	if rng.start <= 0 || len(directives) == 0 {
		return nil
	}

	seen := make(map[string]struct{})
	add := func(ids []string) {
		for _, id := range ids {
			seen[id] = struct{}{}
		}
	}

	// Standalone directives placed directly above the server entry.
	for line := rng.start - 1; line >= 1; line-- {
		d, ok := directives[line]
		if !ok || !d.standalone {
			break
		}
		add(d.rules)
	}

	// Directives on the server line itself or anywhere inside the server block.
	end := max(rng.end, rng.start)
	for line := rng.start; line <= end; line++ {
		if d, ok := directives[line]; ok {
			add(d.rules)
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
