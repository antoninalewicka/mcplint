package parser

import (
	"bytes"
	"encoding/json"
)

type lineRange struct {
	start int
	end   int
}

func serverLineRanges(data []byte) map[string]lineRange {
	lines := make(map[string]lineRange)
	dec := json.NewDecoder(bytes.NewReader(data))

	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return lines
	}

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return lines
		}
		key, ok := keyTok.(string)
		if !ok || (key != "mcpServers" && key != "servers") {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return lines
			}
			continue
		}

		openTok, err := dec.Token()
		if err != nil || openTok != json.Delim('{') {
			return lines
		}
		for dec.More() {
			nameTok, err := dec.Token()
			if err != nil {
				return lines
			}
			name, isName := nameTok.(string)
			startLine := 0
			if isName {
				off := dec.InputOffset()
				startLine = 1 + bytes.Count(data[:off], []byte{'\n'})
			}
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return lines
			}
			if isName {
				endOff := dec.InputOffset()
				endLine := 1 + bytes.Count(data[:endOff], []byte{'\n'})
				lines[name] = lineRange{start: startLine, end: endLine}
			}
		}
		_, _ = dec.Token()
	}

	return lines
}
