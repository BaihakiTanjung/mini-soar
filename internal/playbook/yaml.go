package playbook

import (
	"fmt"
	"strconv"
	"strings"
)

// line is one indented YAML line. This parser is a deliberate subset: block
// mappings, block sequences, quoted/plain scalars, inline [a, b] lists and
// comments — everything the shipped playbooks use.
// ponytail: no anchors, no block scalars, no multi-document. Playbooks needing
// those -> swap this file for gopkg.in/yaml.v3 (one dep, one call site:
// LoadPlaybooks).
type line struct {
	indent  int
	content string
}

// ParseYAML parses the playbook subset into map[string]any / []any / scalars.
func ParseYAML(src string) (any, error) {
	lines, err := lex(src)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, nil
	}
	v, i, err := parseBlock(lines, 0, lines[0].indent)
	if err != nil {
		return nil, err
	}
	if i != len(lines) {
		return nil, fmt.Errorf("yaml: unexpected content at line %q", lines[i].content)
	}
	return v, nil
}

func lex(src string) ([]line, error) {
	var out []line
	for _, raw := range strings.Split(strings.ReplaceAll(src, "\t", "  "), "\n") {
		trimmed := strings.TrimRight(stripComment(raw), " ")
		if strings.TrimSpace(trimmed) == "" {
			continue
		}
		indent := len(trimmed) - len(strings.TrimLeft(trimmed, " "))
		out = append(out, line{indent: indent, content: strings.TrimSpace(trimmed)})
	}
	// Rewrite "- key: value" into "-" then the mapping at indent+2, so the
	// block parser only ever sees a bare "-" and one uniform shape.
	for changed := true; changed; {
		changed = false
		var next []line
		for _, l := range out {
			if strings.HasPrefix(l.content, "- ") && strings.TrimSpace(l.content[2:]) != "" {
				next = append(next,
					line{indent: l.indent, content: "-"},
					line{indent: l.indent + 2, content: strings.TrimSpace(l.content[2:])})
				changed = true
				continue
			}
			next = append(next, l)
		}
		out = next
	}
	return out, nil
}

// stripComment drops a trailing "# ..." that is not inside quotes.
func stripComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return s[:i]
		}
	}
	return s
}

func parseBlock(lines []line, i, indent int) (any, int, error) {
	if i >= len(lines) {
		return nil, i, nil
	}
	if lines[i].content == "-" {
		return parseSeq(lines, i, indent)
	}
	return parseMap(lines, i, indent)
}

func parseSeq(lines []line, i, indent int) (any, int, error) {
	out := []any{}
	for i < len(lines) && lines[i].indent == indent && lines[i].content == "-" {
		i++
		if i < len(lines) && lines[i].indent > indent {
			v, next, err := parseBlock(lines, i, lines[i].indent)
			if err != nil {
				return nil, next, err
			}
			out = append(out, v)
			i = next
			continue
		}
		out = append(out, nil)
	}
	return out, i, nil
}

func parseMap(lines []line, i, indent int) (any, int, error) {
	out := map[string]any{}
	for i < len(lines) && lines[i].indent == indent && lines[i].content != "-" {
		key, rest, err := splitKey(lines[i].content)
		if err != nil {
			return nil, i, err
		}
		i++
		if rest == "" {
			if i < len(lines) && lines[i].indent > indent {
				v, next, err := parseBlock(lines, i, lines[i].indent)
				if err != nil {
					return nil, next, err
				}
				out[key] = v
				i = next
			} else {
				out[key] = nil
			}
			continue
		}
		out[key], err = parseScalar(rest)
		if err != nil {
			return nil, i, err
		}
	}
	return out, i, nil
}

func splitKey(s string) (string, string, error) {
	var quote byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == ':':
			if i+1 == len(s) || s[i+1] == ' ' {
				v, err := parseScalar(strings.TrimSpace(s[:i]))
				if err != nil {
					return "", "", err
				}
				return fmt.Sprint(v), strings.TrimSpace(s[i+1:]), nil
			}
		}
	}
	return "", "", fmt.Errorf("yaml: expected key: value, got %q", s)
}

func parseScalar(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if s[0] == '[' && s[len(s)-1] == ']' {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		out := []any{}
		if inner == "" {
			return out, nil
		}
		for _, part := range splitTop(inner, ',') {
			v, err := parseScalar(part)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	if s[0] == '"' || s[0] == '\'' {
		if len(s) < 2 || s[len(s)-1] != s[0] {
			return nil, fmt.Errorf("yaml: unterminated string %q", s)
		}
		return s[1 : len(s)-1], nil
	}
	switch s {
	case "true", "True":
		return true, nil
	case "false", "False":
		return false, nil
	case "null", "~":
		return nil, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, nil
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f, nil
	}
	return s, nil
}

// splitTop splits on sep outside quotes/brackets.
func splitTop(s string, sep byte) []string {
	var out []string
	var quote byte
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '[':
			depth++
		case c == ']':
			depth--
		case c == sep && depth == 0:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}
