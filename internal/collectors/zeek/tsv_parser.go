package zeek

import (
	"errors"
	"strings"
)

// TSVParser parses Zeek tab-separated files dynamically by tracking header comments.
type TSVParser struct {
	separator string
	fields    []string
	types     []string
}

// NewTSVParser creates a new TSVParser with default tab separators.
func NewTSVParser() *TSVParser {
	return &TSVParser{
		separator: "\t",
	}
}

// ParseHeader processes metadata comment lines starting with '#'.
func (p *TSVParser) ParseHeader(line string) bool {
	if !strings.HasPrefix(line, "#") {
		return false
	}

	if strings.HasPrefix(line, "#separator") {
		// Separator might be defined as an escaped string like \x09 or standard space
		parts := strings.Split(line, " ")
		if len(parts) >= 2 {
			sepVal := parts[1]
			if sepVal == "\\x09" {
				p.separator = "\t"
			} else {
				p.separator = sepVal
			}
		}
		return true
	}

	if strings.HasPrefix(line, "#fields") {
		headerRaw := line[7:]
		if len(headerRaw) > 0 && (headerRaw[0] == '\t' || headerRaw[0] == ' ') {
			headerRaw = headerRaw[1:]
		}
		p.fields = strings.Split(headerRaw, p.separator)
		return true
	}

	if strings.HasPrefix(line, "#types") {
		headerRaw := line[6:]
		if len(headerRaw) > 0 && (headerRaw[0] == '\t' || headerRaw[0] == ' ') {
			headerRaw = headerRaw[1:]
		}
		p.types = strings.Split(headerRaw, p.separator)
		return true
	}

	return true
}

// ParseLine converts a standard data row into a key-value map.
func (p *TSVParser) ParseLine(line string) (map[string]interface{}, error) {
	if len(p.fields) == 0 {
		return nil, errors.New("cannot parse log row: #fields header not initialized")
	}

	values := strings.Split(line, p.separator)
	if len(values) != len(p.fields) {
		return nil, errors.New("column count mismatch in data row")
	}

	record := make(map[string]interface{})
	for i, field := range p.fields {
		val := values[i]
		if val == "-" || val == "(empty)" {
			// Unset or empty value
			record[field] = nil
			continue
		}
		record[field] = val
	}

	return record, nil
}
