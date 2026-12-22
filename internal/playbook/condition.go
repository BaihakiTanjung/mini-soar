package playbook

import (
	"fmt"
	"strconv"
	"strings"
)

// Eval evaluates a playbook condition. It is NOT an expression evaluator: the
// grammar is only `operand (<op> operand)?` joined by `&&` / `||`, where an
// operand is a field reference (`{{user}}`, `enrich_ip.malicious`) or a literal
// (quoted string, number, true/false). There is no identifier lookup, no call
// syntax, no reflection — so alert data can never become source. The Python
// version had an eval RCE (t_83b68eb6) guarded by a whitelist; this has no eval
// to guard.
//
// ponytail: no parentheses, no arithmetic, no `in`. Add when a shipped playbook
// needs them.
func Eval(cond string, ctx map[string]any) (bool, error) {
	toks, err := lexCond(cond)
	if err != nil {
		return false, err
	}
	p := &condParser{toks: toks, ctx: ctx}
	v, err := p.or()
	if err != nil {
		return false, err
	}
	if p.pos != len(p.toks) {
		return false, fmt.Errorf("condition: unexpected %q", p.toks[p.pos].lit)
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("condition: result is not boolean")
	}
	return b, nil
}

type tokKind int

const (
	tokIdent tokKind = iota
	tokString
	tokNumber
	tokBool
	tokOpValue // == != > >= < <=
	tokAnd
	tokOr
)

type token struct {
	kind tokKind
	lit  string // ident path, literal text, or operator
}

func lexCond(s string) ([]token, error) {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++

		case c == '{' && i+1 < len(s) && s[i+1] == '{':
			end := strings.Index(s[i+2:], "}}")
			if end < 0 {
				return nil, fmt.Errorf("condition: unterminated {{ reference")
			}
			out = append(out, token{tokIdent, strings.TrimSpace(s[i+2 : i+2+end])})
			i += 2 + end + 2

		case c == '"' || c == '\'':
			end := strings.IndexByte(s[i+1:], c)
			if end < 0 {
				return nil, fmt.Errorf("condition: unterminated string")
			}
			out = append(out, token{tokString, s[i+1 : i+1+end]})
			i += end + 2

		case c >= '0' && c <= '9' || (c == '-' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9'):
			j := i + 1
			for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] == '.') {
				j++
			}
			out = append(out, token{tokNumber, s[i:j]})
			i = j

		case isIdentStart(c):
			j := i
			for j < len(s) && isIdentPart(s[j]) {
				j++
			}
			word := s[i:j]
			switch word {
			case "true", "True":
				out = append(out, token{tokBool, "true"})
			case "false", "False":
				out = append(out, token{tokBool, "false"})
			default:
				out = append(out, token{tokIdent, word})
			}
			i = j

		case c == '&' && i+1 < len(s) && s[i+1] == '&':
			out = append(out, token{tokAnd, "&&"})
			i += 2

		case c == '|' && i+1 < len(s) && s[i+1] == '|':
			out = append(out, token{tokOr, "||"})
			i += 2

		case strings.ContainsRune("=!<>", rune(c)):
			j := i + 1
			if j < len(s) && s[j] == '=' {
				j++
			}
			op := s[i:j]
			if op != "==" && op != "!=" && op != ">" && op != ">=" && op != "<" && op != "<=" {
				return nil, fmt.Errorf("condition: bad operator %q", op)
			}
			out = append(out, token{tokOpValue, op})
			i = j

		default:
			return nil, fmt.Errorf("condition: unexpected character %q", string(c))
		}
	}
	return out, nil
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || c >= '0' && c <= '9' || c == '.'
}

type condParser struct {
	toks []token
	pos  int
	ctx  map[string]any
}

func (p *condParser) peek() (token, bool) {
	if p.pos < len(p.toks) {
		return p.toks[p.pos], true
	}
	return token{}, false
}

func (p *condParser) or() (any, error) {
	left, err := p.and()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != tokOr {
			return left, nil
		}
		p.pos++
		l, err := toBool(left)
		if err != nil {
			return nil, err
		}
		right, err := p.and()
		if err != nil {
			return nil, err
		}
		if l {
			continue // short-circuit; right already parsed+validated
		}
		if r, err := toBool(right); err == nil {
			left = r
		}
	}
}

func (p *condParser) and() (any, error) {
	left, err := p.cmp()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != tokAnd {
			return left, nil
		}
		p.pos++
		l, err := toBool(left)
		if err != nil {
			return nil, err
		}
		right, err := p.cmp()
		if err != nil {
			return nil, err
		}
		if !l {
			continue
		}
		if r, err := toBool(right); err == nil {
			left = r
		}
	}
}

func (p *condParser) cmp() (any, error) {
	left, err := p.operand()
	if err != nil {
		return nil, err
	}
	t, ok := p.peek()
	if !ok || t.kind != tokOpValue {
		return left, nil
	}
	p.pos++
	right, err := p.operand()
	if err != nil {
		return nil, err
	}
	return compare(left, right, t.lit)
}

func (p *condParser) operand() (any, error) {
	t, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("condition: unexpected end")
	}
	p.pos++
	switch t.kind {
	case tokString:
		return t.lit, nil
	case tokBool:
		return t.lit == "true", nil
	case tokNumber:
		if n, err := strconv.ParseInt(t.lit, 10, 64); err == nil {
			return n, nil
		}
		f, err := strconv.ParseFloat(t.lit, 64)
		if err != nil {
			return nil, fmt.Errorf("condition: bad number %q", t.lit)
		}
		return f, nil
	case tokIdent:
		return resolve(p.ctx, t.lit), nil
	}
	return nil, fmt.Errorf("condition: unexpected %q", t.lit)
}

// resolve walks a dotted path. A missing path yields nil (the comparison is
// then false), matching the Python render-then-compare behaviour.
func resolve(ctx map[string]any, path string) any {
	var cur any = ctx
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

func toBool(v any) (bool, error) {
	if b, ok := v.(bool); ok {
		return b, nil
	}
	return false, fmt.Errorf("condition: operand of &&/|| is not boolean")
}

func compare(a, b any, op string) (any, error) {
	if op == "==" || op == "!=" {
		eq := equal(a, b)
		if op == "!=" {
			eq = !eq
		}
		return eq, nil
	}
	c, ok := order(a, b)
	if !ok {
		return nil, fmt.Errorf("condition: cannot order %T and %T", a, b)
	}
	switch op {
	case ">":
		return c > 0, nil
	case ">=":
		return c >= 0, nil
	case "<":
		return c < 0, nil
	default: // "<="
		return c <= 0, nil
	}
}

func equal(a, b any) bool {
	if fa, ok := num(a); ok {
		if fb, ok := num(b); ok {
			return fa == fb
		}
	}
	if ba, ok := a.(bool); ok {
		bb, ok := b.(bool)
		return ok && ba == bb
	}
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func order(a, b any) (int, bool) {
	fa, aok := num(a)
	fb, bok := num(b)
	if aok && bok {
		switch {
		case fa < fb:
			return -1, true
		case fa > fb:
			return 1, true
		}
		return 0, true
	}
	sa, bIsA := a.(string)
	sb, bIsB := b.(string)
	if bIsA && bIsB {
		return strings.Compare(sa, sb), true
	}
	return 0, false
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}
