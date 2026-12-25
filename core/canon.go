// SPDX-License-Identifier: Apache-2.0
// Package core ports the frozen Bubble v1.0.0 primitives, plus the v1.0.1
// era_destroy module, consumed by the production overlay port.
//
// Canon resembles Python json.dumps(obj, sort_keys=True, ensure_ascii=True,
// allow_nan=False) byte for byte: default ", " and ": " separators, Python
// float repr, lowercase \uXXXX escapes, and keys sorted by Unicode code point.
package core

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CanonError reports a canonicalisation or strict-parse refusal.
type CanonError struct{ Message string }

func (e *CanonError) Error() string { return e.Message }

func canonErr(format string, args ...any) error {
	return &CanonError{Message: fmt.Sprintf(format, args...)}
}

// PyFloat marks an explicit Python float value (IEEE double).
type PyFloat float64

const maxCanonDepth = 2000

// Dumps returns the canonical JSON encoding of value.
func Dumps(value any) (string, error) {
	var out strings.Builder
	if err := serialize(value, &out, 0); err != nil {
		return "", err
	}
	return out.String(), nil
}

// CanonicalBytes returns UTF-8 bytes of Dumps.
func CanonicalBytes(value any) ([]byte, error) {
	s, err := Dumps(value)
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

func pythonFloatRepr(value float64) (string, error) {
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return "", canonErr("Out of range float values are not JSON compliant")
	}
	if value == 0 {
		if math.Signbit(value) {
			return "-0.0", nil
		}
		return "0.0", nil
	}
	negative := value < 0
	abs := math.Abs(value)
	text := strconv.FormatFloat(abs, 'e', -1, 64)
	parts := strings.SplitN(text, "e", 2)
	if len(parts) != 2 {
		return "", canonErr("float formatting failed")
	}
	mantissa := parts[0]
	exponent, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", canonErr("float exponent parse failed")
	}
	digits := strings.Replace(mantissa, ".", "", 1)
	var out string
	if exponent >= 16 || exponent < -4 {
		lead := digits
		if len(digits) > 1 {
			lead = digits[:1] + "." + digits[1:]
		}
		sign := "+"
		if exponent < 0 {
			sign = "-"
		}
		mag := strconv.Itoa(int(math.Abs(float64(exponent))))
		if len(mag) < 2 {
			mag = "0" + mag
		}
		out = fmt.Sprintf("%se%s%s", lead, sign, mag)
	} else if exponent >= 0 {
		if len(digits) <= exponent+1 {
			out = digits + strings.Repeat("0", exponent+1-len(digits)) + ".0"
		} else {
			out = digits[:exponent+1] + "." + digits[exponent+1:]
		}
	} else {
		out = "0." + strings.Repeat("0", -exponent-1) + digits
	}
	if negative {
		return "-" + out, nil
	}
	return out, nil
}

func encodeJSONString(value string) (string, error) {
	if !utf8.ValidString(value) {
		return "", canonErr("invalid string encoding: lone surrogate")
	}
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if r < 0x20 || r >= 0x7f {
				if r > 0xffff {
					r -= 0x10000
					hi := 0xd800 + (r >> 10)
					lo := 0xdc00 + (r & 0x3ff)
					fmt.Fprintf(&out, `\u%04x\u%04x`, hi, lo)
				} else {
					fmt.Fprintf(&out, `\u%04x`, r)
				}
			} else {
				out.WriteRune(r)
			}
		}
	}
	out.WriteByte('"')
	return out.String(), nil
}

func serialize(value any, out *strings.Builder, depth int) error {
	if depth > maxCanonDepth {
		return canonErr("JSON nesting too deep")
	}
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if v {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case string:
		s, err := encodeJSONString(v)
		if err != nil {
			return err
		}
		out.WriteString(s)
	case PyFloat:
		s, err := pythonFloatRepr(float64(v))
		if err != nil {
			return err
		}
		out.WriteString(s)
	case float64:
		s, err := pythonFloatRepr(v)
		if err != nil {
			return err
		}
		out.WriteString(s)
	case float32:
		s, err := pythonFloatRepr(float64(v))
		if err != nil {
			return err
		}
		out.WriteString(s)
	case int:
		out.WriteString(strconv.Itoa(v))
	case int8:
		out.WriteString(strconv.FormatInt(int64(v), 10))
	case int16:
		out.WriteString(strconv.FormatInt(int64(v), 10))
	case int32:
		out.WriteString(strconv.FormatInt(int64(v), 10))
	case int64:
		out.WriteString(strconv.FormatInt(v, 10))
	case uint:
		out.WriteString(strconv.FormatUint(uint64(v), 10))
	case uint8:
		out.WriteString(strconv.FormatUint(uint64(v), 10))
	case uint16:
		out.WriteString(strconv.FormatUint(uint64(v), 10))
	case uint32:
		out.WriteString(strconv.FormatUint(uint64(v), 10))
	case uint64:
		out.WriteString(strconv.FormatUint(v, 10))
	case *big.Int:
		if v == nil {
			return canonErr("nil big integer")
		}
		out.WriteString(v.String())
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteString(", ")
			}
			if err := serialize(item, out, depth+1); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case []string:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteString(", ")
			}
			if err := serialize(item, out, depth+1); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteString(", ")
			}
			ek, err := encodeJSONString(key)
			if err != nil {
				return err
			}
			out.WriteString(ek)
			out.WriteString(": ")
			if err := serialize(v[key], out, depth+1); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return canonErr("Object of type %T is not JSON serializable", value)
	}
	return nil
}

// Strict parser matching the TypeScript port's strict loads contract.

type parser struct {
	text string
	pos  int
}

// Loads parses one strict JSON object; duplicate keys, lone surrogates and
// non-finite constants are refused.
func Loads(text string) (map[string]any, error) {
	if !utf8.ValidString(text) {
		return nil, canonErr("invalid string encoding: lone surrogate")
	}
	p := &parser{text: text}
	p.skipWS()
	value, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.text) {
		return nil, canonErr("Extra data at position %d", p.pos)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, canonErr("top level JSON value must be an object")
	}
	return obj, nil
}

func (p *parser) skipWS() {
	for p.pos < len(p.text) {
		switch p.text[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) errf(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return canonErr("%s at position %d", msg, p.pos)
}

func (p *parser) parseValue(depth int) (any, error) {
	if depth > maxCanonDepth {
		return nil, canonErr("JSON nesting too deep")
	}
	if p.pos >= len(p.text) {
		return nil, p.errf("Expecting value")
	}
	switch p.text[p.pos] {
	case '{':
		return p.parseObject(depth)
	case '[':
		return p.parseArray(depth)
	case '"':
		return p.parseString()
	case 't':
		return p.parseLiteral("true", true)
	case 'f':
		return p.parseLiteral("false", false)
	case 'n':
		return p.parseLiteral("null", nil)
	case 'N':
		if strings.HasPrefix(p.text[p.pos:], "NaN") {
			return nil, canonErr("invalid constant: NaN")
		}
	case 'I':
		if strings.HasPrefix(p.text[p.pos:], "Infinity") {
			return nil, canonErr("invalid constant: Infinity")
		}
	case '-':
		if strings.HasPrefix(p.text[p.pos:], "-Infinity") {
			return nil, canonErr("invalid constant: -Infinity")
		}
		if p.pos+1 < len(p.text) && p.text[p.pos+1] >= '0' && p.text[p.pos+1] <= '9' {
			return p.parseNumber()
		}
	default:
		if p.text[p.pos] >= '0' && p.text[p.pos] <= '9' {
			return p.parseNumber()
		}
	}
	return nil, p.errf("Expecting value")
}

func (p *parser) parseLiteral(literal string, value any) (any, error) {
	if !strings.HasPrefix(p.text[p.pos:], literal) {
		return nil, p.errf("Expecting value")
	}
	p.pos += len(literal)
	return value, nil
}

func (p *parser) parseObject(depth int) (any, error) {
	p.pos++
	out := make(map[string]any)
	p.skipWS()
	if p.pos < len(p.text) && p.text[p.pos] == '}' {
		p.pos++
		return out, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.text) || p.text[p.pos] != '"' {
			return nil, p.errf("Expecting property name enclosed in double quotes")
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, ok := out[key]; ok {
			return nil, canonErr("duplicate key: %s", key)
		}
		p.skipWS()
		if p.pos >= len(p.text) || p.text[p.pos] != ':' {
			return nil, p.errf("Expecting ':' delimiter")
		}
		p.pos++
		p.skipWS()
		val, err := p.parseValue(depth + 1)
		if err != nil {
			return nil, err
		}
		out[key] = val
		p.skipWS()
		if p.pos >= len(p.text) {
			return nil, p.errf("Expecting ',' delimiter")
		}
		switch p.text[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return out, nil
		default:
			return nil, p.errf("Expecting ',' delimiter")
		}
	}
}

func (p *parser) parseArray(depth int) (any, error) {
	p.pos++
	out := make([]any, 0)
	p.skipWS()
	if p.pos < len(p.text) && p.text[p.pos] == ']' {
		p.pos++
		return out, nil
	}
	for {
		p.skipWS()
		val, err := p.parseValue(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, val)
		p.skipWS()
		if p.pos >= len(p.text) {
			return nil, p.errf("Expecting ',' delimiter")
		}
		switch p.text[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out, nil
		default:
			return nil, p.errf("Expecting ',' delimiter")
		}
	}
}

func (p *parser) parseString() (string, error) {
	p.pos++
	var out strings.Builder
	for {
		if p.pos >= len(p.text) {
			return "", p.errf("Unterminated string starting at")
		}
		c := p.text[p.pos]
		if c == '"' {
			p.pos++
			return out.String(), nil
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.text) {
				return "", p.errf("Invalid \\escape")
			}
			esc := p.text[p.pos]
			switch esc {
			case '"':
				out.WriteByte('"')
			case '\\':
				out.WriteByte('\\')
			case '/':
				out.WriteByte('/')
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			case 'u':
				r, err := p.parseUnicodeEscape()
				if err != nil {
					return "", err
				}
				out.WriteRune(r)
			default:
				return "", p.errf("Invalid \\escape")
			}
			p.pos++
			continue
		}
		if c < 0x20 {
			return "", p.errf("Invalid control character")
		}
		r, size := utf8.DecodeRuneInString(p.text[p.pos:])
		if r == utf8.RuneError && size == 1 {
			return "", p.errf("invalid string encoding: lone surrogate")
		}
		out.WriteRune(r)
		p.pos += size
	}
}

func (p *parser) parseUnicodeEscape() (rune, error) {
	// p.pos points at 'u'.
	if p.pos+5 > len(p.text) {
		return 0, p.errf("Invalid \\uXXXX escape")
	}
	hexPart := p.text[p.pos+1 : p.pos+5]
	val, err := strconv.ParseUint(hexPart, 16, 16)
	if err != nil {
		return 0, p.errf("Invalid \\uXXXX escape")
	}
	p.pos += 4
	r := rune(val)
	if r >= 0xd800 && r <= 0xdbff {
		if p.pos+7 > len(p.text) || p.text[p.pos+1] != '\\' || p.text[p.pos+2] != 'u' {
			return 0, canonErr("invalid string encoding: lone surrogate")
		}
		lowHex := p.text[p.pos+3 : p.pos+7]
		lowVal, err := strconv.ParseUint(lowHex, 16, 16)
		if err != nil || lowVal < 0xdc00 || lowVal > 0xdfff {
			return 0, canonErr("invalid string encoding: lone surrogate")
		}
		p.pos += 6
		r = 0x10000 + (r-0xd800)<<10 + (rune(lowVal) - 0xdc00)
	} else if r >= 0xdc00 && r <= 0xdfff {
		return 0, canonErr("invalid string encoding: lone surrogate")
	}
	return r, nil
}

func (p *parser) parseNumber() (any, error) {
	start := p.pos
	if p.text[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.text) {
		return nil, p.errf("Expecting value")
	}
	if p.text[p.pos] == '0' {
		p.pos++
	} else if p.text[p.pos] >= '1' && p.text[p.pos] <= '9' {
		for p.pos < len(p.text) && p.text[p.pos] >= '0' && p.text[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return nil, p.errf("Expecting value")
	}
	isFloat := false
	if p.pos < len(p.text) && p.text[p.pos] == '.' {
		isFloat = true
		p.pos++
		digitsStart := p.pos
		for p.pos < len(p.text) && p.text[p.pos] >= '0' && p.text[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == digitsStart {
			return nil, p.errf("Expecting value")
		}
	}
	if p.pos < len(p.text) && (p.text[p.pos] == 'e' || p.text[p.pos] == 'E') {
		isFloat = true
		p.pos++
		if p.pos < len(p.text) && (p.text[p.pos] == '+' || p.text[p.pos] == '-') {
			p.pos++
		}
		expStart := p.pos
		for p.pos < len(p.text) && p.text[p.pos] >= '0' && p.text[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == expStart {
			return nil, p.errf("Expecting value")
		}
	}
	literal := p.text[start:p.pos]
	if !isFloat {
		if n, err := strconv.ParseInt(literal, 10, 64); err == nil {
			return n, nil
		}
		// Parse as arbitrary precision integer.
		n := new(big.Int)
		if _, ok := n.SetString(literal, 10); !ok {
			return nil, p.errf("Expecting value")
		}
		return n, nil
	}
	f, err := strconv.ParseFloat(literal, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, canonErr("non-finite number: %s", literal)
	}
	return PyFloat(f), nil
}

// Roundtrips reports whether text parses strictly and re-serialises identically.
func Roundtrips(text string) bool {
	obj, err := Loads(text)
	if err != nil {
		return false
	}
	out, err := Dumps(obj)
	if err != nil {
		return false
	}
	return out == text
}

// ErrCanon is a sentinel used only for errors.Is checks where a caller wants
// any canonicalisation failure.
var ErrCanon = errors.New("canonicalisation failure")
