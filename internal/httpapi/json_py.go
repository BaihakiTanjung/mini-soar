package httpapi

import (
	"errors"
	"math"
	"strconv"
	"strings"
)

// jerr is one CPython json.JSONDecodeError: pos is a code-point offset into the
// body, msg is the exact message json.loads raises.
type jerr struct {
	pos int
	msg string
}

// pyJSON ports CPython's json decoder (json/decoder.py + json/scanner.py) so a
// malformed body yields the same loc offset and ctx.error text the Python
// service emits. encoding/json's offsets and wording are a different language;
// FastAPI puts `e.pos` in loc and `e.msg` in ctx.error, so both have to match.
//
// ponytail: ASCII digits only (\d in Python also takes unicode digits), and a
// lone surrogate is written as U+FFFD where Python's str keeps it and blows up
// serialising the 422 (500). Both are pathological; fix only if a client cares.
type pyJSON struct{ s []rune }

// pyDecode is json.loads: decode one value, then require only whitespace.
func pyDecode(body []byte) (any, *jerr) {
	p := pyJSON{[]rune(string(body))}
	v, end, e := p.scanOnce(p.ws(0))
	if e != nil {
		return nil, e
	}
	if end = p.ws(end); end != len(p.s) {
		return nil, &jerr{end, "Extra data"}
	}
	return v, nil
}

func (p pyJSON) ws(i int) int {
	for i < len(p.s) {
		switch p.s[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

// str is a Python slice s[i:j], clamped.
func (p pyJSON) str(i, j int) string {
	if i > len(p.s) {
		i = len(p.s)
	}
	if j > len(p.s) {
		j = len(p.s)
	}
	if i < 0 {
		i = 0
	}
	if j < i {
		j = i
	}
	return string(p.s[i:j])
}

// scanOnce parses one value starting at i (no leading whitespace).
func (p pyJSON) scanOnce(i int) (any, int, *jerr) {
	if i >= len(p.s) {
		return nil, 0, &jerr{i, "Expecting value"}
	}
	switch c := p.s[i]; c {
	case '"':
		s, end, e := p.scanString(i + 1)
		return s, end, e
	case '{':
		return p.obj(i + 1)
	case '[':
		return p.arr(i + 1)
	case 'n':
		if p.str(i, i+4) == "null" {
			return nil, i + 4, nil
		}
	case 't':
		if p.str(i, i+4) == "true" {
			return true, i + 4, nil
		}
	case 'f':
		if p.str(i, i+5) == "false" {
			return false, i + 5, nil
		}
	}
	if v, end, ok := p.number(i); ok {
		return v, end, nil
	}
	switch p.str(i, i+9) {
	case "NaN":
		return math.NaN(), i + 3, nil
	case "Infinity":
		return math.Inf(1), i + 8, nil
	case "-Infinity":
		return math.Inf(-1), i + 9, nil
	}
	return nil, 0, &jerr{i, "Expecting value"}
}

// number matches NUMBER_RE = (-?(?:0|[1-9]\d*))(\.\d+)?([eE][-+]?\d+)?.
func (p pyJSON) number(i int) (any, int, bool) {
	j := i
	if j < len(p.s) && p.s[j] == '-' {
		j++
	}
	if j < len(p.s) && p.s[j] == '0' {
		j++ // 0 alone: a leading zero is not a digit run
	} else {
		if j >= len(p.s) || p.s[j] < '1' || p.s[j] > '9' {
			return nil, 0, false
		}
		for j++; j < len(p.s) && p.s[j] >= '0' && p.s[j] <= '9'; j++ {
		}
	}
	intEnd := j
	if j+1 < len(p.s) && p.s[j] == '.' && p.s[j+1] >= '0' && p.s[j+1] <= '9' {
		for j++; j < len(p.s) && p.s[j] >= '0' && p.s[j] <= '9'; j++ {
		}
	}
	if j < len(p.s) && (p.s[j] == 'e' || p.s[j] == 'E') {
		k := j + 1
		if k < len(p.s) && (p.s[k] == '+' || p.s[k] == '-') {
			k++
		}
		if k < len(p.s) && p.s[k] >= '0' && p.s[k] <= '9' {
			for j = k; j < len(p.s) && p.s[j] >= '0' && p.s[j] <= '9'; j++ {
			}
		}
	}
	if j == intEnd {
		// pure integer literal: Python keeps an int, so a 422's echoed input
		// stays an integer rather than picking up a float's exponent form.
		if n, err := strconv.ParseInt(string(p.s[i:j]), 10, 64); err == nil {
			return n, j, true
		}
	}
	f, err := strconv.ParseFloat(string(p.s[i:j]), 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		// ErrRange still yields the Python value (float("1e400") == inf).
		return nil, 0, false
	}
	return f, j, true
}

// scanString reads a string body starting just after the opening quote.
func (p pyJSON) scanString(i int) (string, int, *jerr) {
	begin, end := i-1, i
	var sb strings.Builder
	for {
		start := end
		for end < len(p.s) && p.s[end] != '"' && p.s[end] != '\\' && p.s[end] >= 0x20 {
			end++
		}
		if end >= len(p.s) {
			return "", 0, &jerr{begin, "Unterminated string starting at"}
		}
		sb.WriteString(string(p.s[start:end]))
		terminator := p.s[end]
		end++
		if terminator == '"' {
			return sb.String(), end, nil
		}
		if terminator != '\\' {
			return "", 0, &jerr{end - 1, "Invalid control character at"}
		}
		if end >= len(p.s) {
			return "", 0, &jerr{begin, "Unterminated string starting at"}
		}
		esc := p.s[end]
		if esc != 'u' {
			switch esc {
			case '"', '\\', '/':
				sb.WriteRune(esc)
			case 'b':
				sb.WriteByte('\b')
			case 'f':
				sb.WriteByte('\f')
			case 'n':
				sb.WriteByte('\n')
			case 'r':
				sb.WriteByte('\r')
			case 't':
				sb.WriteByte('\t')
			default:
				return "", 0, &jerr{end - 1, "Invalid \\escape"}
			}
			end++
			continue
		}
		uni, e := p.u4(end)
		if e != nil {
			return "", 0, e
		}
		end += 5
		if uni >= 0xd800 && uni <= 0xdbff && p.str(end, end+2) == "\\u" {
			uni2, e := p.u4(end + 1)
			if e != nil {
				return "", 0, e
			}
			if uni2 >= 0xdc00 && uni2 <= 0xdfff {
				uni = 0x10000 + (uni-0xd800)<<10 | (uni2 - 0xdc00)
				end += 6
			}
		}
		sb.WriteRune(rune(uni))
	}
}

// u4 is the C scanner's \uXXXX read: pos is the index of the 'u'. Unlike the
// pure-Python scanstring, the C one also demands a character after the four hex
// digits, so a doc truncated mid-escape reports Invalid \uXXXX escape here.
func (p pyJSON) u4(pos int) (int, *jerr) {
	if pos+5 >= len(p.s) {
		return 0, &jerr{pos, "Invalid \\uXXXX escape"}
	}
	esc := p.str(pos+1, pos+5)
	if esc[1] == 'x' || esc[1] == 'X' {
		return 0, &jerr{pos, "Invalid \\uXXXX escape"}
	}
	v, err := strconv.ParseUint(esc, 16, 32)
	if err != nil {
		return 0, &jerr{pos, "Invalid \\uXXXX escape"}
	}
	return int(v), nil
}

// obj is JSONObject: i is just after the '{'.
func (p pyJSON) obj(i int) (any, int, *jerr) {
	end := i
	next := p.str(end, end+1)
	if next != `"` {
		end = p.ws(end)
		next = p.str(end, end+1)
		if next == "}" {
			return map[string]any{}, end + 1, nil
		}
		if next != `"` {
			return nil, 0, &jerr{end, "Expecting property name enclosed in double quotes"}
		}
	}
	end++
	out := map[string]any{}
	for {
		key, kend, e := p.scanString(end)
		if e != nil {
			return nil, 0, e
		}
		end = kend
		if p.str(end, end+1) != ":" {
			end = p.ws(end)
			if p.str(end, end+1) != ":" {
				return nil, 0, &jerr{end, "Expecting ':' delimiter"}
			}
		}
		end = p.skipWS1(end + 1) // CPython's two-step fast path
		val, vend, e := p.scanOnce(end)
		if e != nil {
			return nil, 0, e
		}
		out[key], end = val, vend
		next := p.str(end, end+1)
		if isWS(next) {
			end = p.ws(end + 1)
			next = p.str(end, end+1)
		}
		end++
		if next == "}" {
			return out, end, nil
		}
		if next != "," {
			return nil, 0, &jerr{end - 1, "Expecting ',' delimiter"}
		}
		end = p.ws(end)
		next = p.str(end, end+1)
		end++
		if next != `"` {
			return nil, 0, &jerr{end - 1, "Expecting property name enclosed in double quotes"}
		}
	}
}

// arr is JSONArray: i is just after the '['.
func (p pyJSON) arr(i int) (any, int, *jerr) {
	end := i
	if p.str(end, end+1) != "" && isWS(p.str(end, end+1)) {
		end = p.skipWS1(end + 1)
	}
	if p.str(end, end+1) == "]" {
		return []any{}, end + 1, nil
	}
	out := []any{}
	for {
		val, vend, e := p.scanOnce(end)
		if e != nil {
			return nil, 0, e
		}
		out, end = append(out, val), vend
		next := p.str(end, end+1)
		if isWS(next) {
			end = p.ws(end + 1)
			next = p.str(end, end+1)
		}
		end++
		if next == "]" {
			return out, end, nil
		}
		if next != "," {
			return nil, 0, &jerr{end - 1, "Expecting ',' delimiter"}
		}
		end = p.skipWS1(end)
	}
}

// skipWS1 is CPython's `if s[i] in _ws: i += 1; if s[i] in _ws: i = _w(s, i+1).end()`
// prelude: one whitespace char then any run.
func (p pyJSON) skipWS1(i int) int {
	if i < len(p.s) && isWSRune(p.s[i]) {
		i++
		if i < len(p.s) && isWSRune(p.s[i]) {
			i = p.ws(i + 1)
		}
	}
	return i
}

func isWS(s string) bool { return s != "" && isWSRune([]rune(s)[0]) }

func isWSRune(r rune) bool { return r == ' ' || r == '	' || r == '\n' || r == '\r' }
