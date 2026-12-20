package parser

import (
	"bytes"
	"encoding/json"
)

func serverLines(data []byte) map[string]int {
	lines := make(map[string]int)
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
			if name, ok := nameTok.(string); ok {
				off := dec.InputOffset()
				lines[name] = 1 + bytes.Count(data[:off], []byte{'\n'})
			}
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return lines
			}
		}
		_, _ = dec.Token()
	}

	return lines
}
