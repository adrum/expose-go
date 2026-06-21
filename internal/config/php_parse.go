package config

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// parsePHPConfig parses `<?php ... return <expr>;` and returns the value of
// <expr>. Only the tier-1 literal subset documented in
// docs/client-config.md §4.1 is accepted; anything else produces a precise
// file:line error.
func parsePHPConfig(data []byte, path string) (any, error) {
	return parsePHPConfigMode(data, path, false)
}

// parsePHPConfigMode is parsePHPConfig with an optional lenient mode. When
// lenient, a top-level array entry whose value the tier-1 evaluator can't
// represent is skipped instead of aborting the whole parse — the config
// loader uses this so a server-oriented key (a closure, implode(), …) the
// client never reads doesn't discard the auth token and servers alongside it.
// The strict path (lenient=false) preserves the precise file:line error.
func parsePHPConfigMode(data []byte, path string, lenient bool) (any, error) {
	p := &phpParser{src: string(data), path: path, line: 1, col: 1}
	p.skipPHPOpen()
	p.skipWS()
	if !p.consumeWord("return") {
		return nil, p.errorf("expected 'return' at top of file")
	}
	p.skipWS()
	var v any
	var err error
	if r, _ := p.peek(); r == '[' && lenient {
		p.advance()
		v, err = p.parseArray(']', true)
	} else {
		v, err = p.parseExpr()
	}
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if !p.consume(';') {
		return nil, p.errorf("expected ';' after top-level value")
	}
	return v, nil
}

// skipValue advances past an array-entry value the tier-1 evaluator can't
// represent (a function call, closure, concatenation, constant fetch, …),
// stopping just before the ',' or closeRune that ends the entry. It reuses
// skipWS (comment/whitespace aware) and the string parsers (so delimiters
// inside strings or comments don't desync it) and tracks bracket depth.
// Returns false on EOF before a boundary is found.
func (p *phpParser) skipValue(closeRune rune) bool {
	depth := 0
	for {
		p.skipWS()
		r, w := p.peek()
		if w == 0 {
			return false
		}
		switch r {
		case '\'':
			if _, err := p.parseSingleString(); err != nil {
				return false
			}
			continue
		case '"':
			if _, err := p.parseDoubleString(); err != nil {
				return false
			}
			continue
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				// A closing bracket at depth 0 is the enclosing array's
				// close — stop without consuming it.
				return true
			}
			depth--
		case ',':
			if depth == 0 {
				return true
			}
		}
		p.advance()
	}
}

type phpParser struct {
	src       string
	path      string
	pos       int
	line, col int
}

func (p *phpParser) errorf(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return fmt.Errorf("config: %s:%d:%d: %s", p.path, p.line, p.col, msg)
}

func (p *phpParser) peek() (rune, int) {
	if p.pos >= len(p.src) {
		return 0, 0
	}
	return utf8.DecodeRuneInString(p.src[p.pos:])
}

func (p *phpParser) advance() rune {
	r, w := p.peek()
	if w == 0 {
		return 0
	}
	p.pos += w
	if r == '\n' {
		p.line++
		p.col = 1
	} else {
		p.col++
	}
	return r
}

func (p *phpParser) consume(r rune) bool {
	rr, w := p.peek()
	if w == 0 || rr != r {
		return false
	}
	p.advance()
	return true
}

// consumeWord matches a bare keyword that is not followed by an identifier
// continuation character.
func (p *phpParser) consumeWord(word string) bool {
	save := p.pos
	sline, scol := p.line, p.col
	for _, want := range word {
		got, w := p.peek()
		if w == 0 || got != want {
			p.pos = save
			p.line, p.col = sline, scol
			return false
		}
		p.advance()
	}
	if rr, _ := p.peek(); isIdentRune(rr) {
		p.pos = save
		p.line, p.col = sline, scol
		return false
	}
	return true
}

func (p *phpParser) skipPHPOpen() {
	// Optional shebang on CLI-runnable files.
	if strings.HasPrefix(p.src[p.pos:], "#!") {
		for {
			r := p.advance()
			if r == 0 || r == '\n' {
				break
			}
		}
	}
	p.skipWS()
	switch {
	case strings.HasPrefix(p.src[p.pos:], "<?php"):
		for i := 0; i < 5; i++ {
			p.advance()
		}
	case strings.HasPrefix(p.src[p.pos:], "<?"):
		p.advance()
		p.advance()
	}
}

func (p *phpParser) skipWS() {
	for {
		r, w := p.peek()
		if w == 0 {
			return
		}
		if unicode.IsSpace(r) {
			p.advance()
			continue
		}
		// Block comment /* ... */
		if r == '/' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '*' {
			p.advance()
			p.advance()
			for {
				rr := p.advance()
				if rr == 0 {
					return
				}
				if rr == '*' {
					if nr, _ := p.peek(); nr == '/' {
						p.advance()
						break
					}
				}
			}
			continue
		}
		// Line comment //...
		if r == '/' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '/' {
			for {
				rr := p.advance()
				if rr == 0 || rr == '\n' {
					break
				}
			}
			continue
		}
		// Line comment #...
		if r == '#' {
			for {
				rr := p.advance()
				if rr == 0 || rr == '\n' {
					break
				}
			}
			continue
		}
		return
	}
}

func (p *phpParser) parseExpr() (any, error) {
	p.skipWS()
	r, _ := p.peek()
	switch {
	case r == '[':
		p.advance()
		return p.parseArray(']', false)
	case r == '\'':
		return p.parseSingleString()
	case r == '"':
		return p.parseDoubleString()
	case r == '-' || r == '+' || (r >= '0' && r <= '9'):
		return p.parseNumber()
	case r == '\\' || isIdentStart(r):
		return p.parseIdentExpr()
	}
	return nil, p.errorf("unexpected character %q", r)
}

// parseArray reads the body of an array literal up to closeRune. The opening
// delimiter must already have been consumed. Returns []any when the keys are
// implicit (sequential 0-based ints), else map[string]any.
func (p *phpParser) parseArray(closeRune rune, recoverEntries bool) (any, error) {
	type kv struct {
		hasKey bool
		key    any
		value  any
	}
	var items []kv

	for {
		p.skipWS()
		if p.consume(closeRune) {
			break
		}
		v, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.consume('=') {
			if !p.consume('>') {
				return nil, p.errorf("expected '=>' after key")
			}
			p.skipWS()
			valStart, vl, vc := p.pos, p.line, p.col
			val, err := p.parseExpr()
			if err != nil {
				// Recovery (top-level config only): the client consumes just a
				// known subset of keys, so a value the tier-1 evaluator can't
				// represent (implode(), a closure, concatenation, …) under a
				// key we ignore must not sink the whole config. Skip the entry
				// and keep going so auth_token/servers still load.
				if recoverEntries {
					p.pos, p.line, p.col = valStart, vl, vc
					if p.skipValue(closeRune) {
						p.skipWS()
						if p.consume(',') {
							continue
						}
						if p.consume(closeRune) {
							break
						}
						continue
					}
				}
				return nil, err
			}
			items = append(items, kv{hasKey: true, key: v, value: val})
		} else {
			items = append(items, kv{value: v})
		}
		p.skipWS()
		if p.consume(',') {
			continue
		}
		p.skipWS()
		if p.consume(closeRune) {
			break
		}
		return nil, p.errorf("expected ',' or %q", closeRune)
	}

	// Decide list vs map. A pure list has no explicit keys; mixed or
	// non-integer-keyed arrays become maps.
	isList := true
	for _, it := range items {
		if it.hasKey {
			isList = false
			break
		}
	}
	if isList {
		out := make([]any, 0, len(items))
		for _, it := range items {
			out = append(out, it.value)
		}
		return out, nil
	}
	out := make(map[string]any, len(items))
	next := int64(0)
	for _, it := range items {
		if !it.hasKey {
			out[formatInt64(next)] = it.value
			next++
			continue
		}
		switch k := it.key.(type) {
		case string:
			out[k] = it.value
		case int64:
			out[formatInt64(k)] = it.value
			if k+1 > next {
				next = k + 1
			}
		default:
			return nil, p.errorf("array key must be string or int, got %T", it.key)
		}
	}
	return out, nil
}

func (p *phpParser) parseSingleString() (string, error) {
	if !p.consume('\'') {
		return "", p.errorf("expected '")
	}
	var b strings.Builder
	for {
		r, w := p.peek()
		if w == 0 {
			return "", p.errorf("unterminated single-quoted string")
		}
		if r == '\'' {
			p.advance()
			return b.String(), nil
		}
		if r == '\\' {
			p.advance()
			nr, nw := p.peek()
			if nw == 0 {
				return "", p.errorf("unterminated escape sequence")
			}
			switch nr {
			case '\\', '\'':
				b.WriteRune(nr)
				p.advance()
			default:
				// PHP treats unknown backslash sequences inside single-quoted
				// strings as a literal backslash followed by the character.
				b.WriteByte('\\')
			}
			continue
		}
		b.WriteRune(r)
		p.advance()
	}
}

func (p *phpParser) parseDoubleString() (string, error) {
	if !p.consume('"') {
		return "", p.errorf("expected \"")
	}
	var b strings.Builder
	for {
		r, w := p.peek()
		if w == 0 {
			return "", p.errorf("unterminated double-quoted string")
		}
		if r == '"' {
			p.advance()
			return b.String(), nil
		}
		if r == '$' {
			return "", p.errorf("variable interpolation is not supported in tier-1 config strings")
		}
		if r == '\\' {
			p.advance()
			nr, nw := p.peek()
			if nw == 0 {
				return "", p.errorf("unterminated escape sequence")
			}
			p.advance()
			switch nr {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'v':
				b.WriteByte('\v')
			case 'f':
				b.WriteByte('\f')
			case '0':
				b.WriteByte(0)
			case '\\', '"', '$':
				b.WriteRune(nr)
			default:
				b.WriteByte('\\')
				b.WriteRune(nr)
			}
			continue
		}
		b.WriteRune(r)
		p.advance()
	}
}

func (p *phpParser) parseNumber() (any, error) {
	start := p.pos
	if !p.consume('-') {
		_ = p.consume('+')
	}
	// Hex
	if strings.HasPrefix(p.src[p.pos:], "0x") || strings.HasPrefix(p.src[p.pos:], "0X") {
		p.advance()
		p.advance()
		for {
			r, _ := p.peek()
			if !isHex(r) {
				break
			}
			p.advance()
		}
		text := p.src[start:p.pos]
		n, err := strconv.ParseInt(text, 0, 64)
		if err != nil {
			return nil, p.errorf("bad hex literal %q", text)
		}
		return n, nil
	}
	isFloat := false
	for {
		r, _ := p.peek()
		if r >= '0' && r <= '9' {
			p.advance()
			continue
		}
		if r == '.' && !isFloat {
			isFloat = true
			p.advance()
			continue
		}
		if r == 'e' || r == 'E' {
			isFloat = true
			p.advance()
			if r2, _ := p.peek(); r2 == '+' || r2 == '-' {
				p.advance()
			}
			continue
		}
		break
	}
	text := p.src[start:p.pos]
	if isFloat {
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return nil, p.errorf("bad float literal %q", text)
		}
		return f, nil
	}
	n, err := strconv.ParseInt(text, 0, 64)
	if err != nil {
		return nil, p.errorf("bad int literal %q", text)
	}
	return n, nil
}

// parseIdentExpr reads a (possibly fully-qualified) identifier and either
// resolves it to a bare keyword (true/false/null), an array() literal
// opening, or a `::class` constant fetch. Anything else is rejected.
func (p *phpParser) parseIdentExpr() (any, error) {
	start := p.pos
	_ = p.consume('\\')
	for {
		if !p.atIdentStart() {
			break
		}
		for p.atIdentRune() {
			p.advance()
		}
		if !p.consume('\\') {
			break
		}
	}
	name := p.src[start:p.pos]
	switch name {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	case "array":
		p.skipWS()
		if !p.consume('(') {
			return nil, p.errorf("expected '(' after 'array'")
		}
		return p.parseArray(')', false)
	}
	p.skipWS()
	if strings.HasPrefix(p.src[p.pos:], "::") {
		p.advance()
		p.advance()
		if p.consumeWord("class") {
			return name, nil
		}
		return nil, p.errorf("expected '::class' after identifier %q", name)
	}
	return nil, p.errorf("unsupported expression %q (tier-1 literal evaluator)", name)
}

func (p *phpParser) atIdentStart() bool {
	r, _ := p.peek()
	return isIdentStart(r)
}

func (p *phpParser) atIdentRune() bool {
	r, _ := p.peek()
	return isIdentRune(r)
}

func isIdentStart(r rune) bool {
	return r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isIdentRune(r rune) bool {
	return isIdentStart(r) || (r >= '0' && r <= '9')
}

func isHex(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}
