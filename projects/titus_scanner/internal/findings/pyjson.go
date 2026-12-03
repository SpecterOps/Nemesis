package findings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf16"
)

// jsonValue is a decoded JSON value that keeps object key order, so it can be printed the way Python's
// json.dumps(value, indent=2) prints what json.loads returned (the format finding summaries have always used).
type jsonValue interface{}

// jsonObject keeps keys in first-seen order; a repeated key keeps its position and takes the last value (as a Python
// dict built by json.loads does).
type jsonObject struct {
	keys   []string
	values map[string]jsonValue
}

func (o *jsonObject) get(key string) (jsonValue, bool) {
	v, ok := o.values[key]
	return v, ok
}

// decodeOrdered parses one JSON document, keeping object key order and number literals.
func decodeOrdered(data []byte) (jsonValue, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder) (jsonValue, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			obj := &jsonObject{values: map[string]jsonValue{}}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("object key is not a string")
				}
				val, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				if _, seen := obj.values[key]; !seen {
					obj.keys = append(obj.keys, key)
				}
				obj.values[key] = val
			}
			if _, err := dec.Token(); err != nil { // closing '}'
				return nil, err
			}
			return obj, nil
		case '[':
			arr := []jsonValue{}
			for dec.More() {
				val, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				arr = append(arr, val)
			}
			if _, err := dec.Token(); err != nil { // closing ']'
				return nil, err
			}
			return arr, nil
		}
		return nil, fmt.Errorf("unexpected delimiter %q", t)
	default:
		return tok, nil // string, json.Number, bool, nil
	}
}

// pyDumpsIndent2 renders v like Python's json.dumps(v, indent=2) (ensure_ascii=True, separators ", "/": ").
func pyDumpsIndent2(v jsonValue) string {
	var b strings.Builder
	writePy(&b, v, 0)
	return b.String()
}

func writePy(b *strings.Builder, v jsonValue, depth int) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writePyString(b, t)
	case json.Number:
		b.WriteString(pyNumber(t))
	case []jsonValue:
		if len(t) == 0 {
			b.WriteString("[]")
			return
		}
		b.WriteString("[")
		for i, item := range t {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString("\n" + strings.Repeat("  ", depth+1))
			writePy(b, item, depth+1)
		}
		b.WriteString("\n" + strings.Repeat("  ", depth) + "]")
	case *jsonObject:
		if len(t.keys) == 0 {
			b.WriteString("{}")
			return
		}
		b.WriteString("{")
		for i, key := range t.keys {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString("\n" + strings.Repeat("  ", depth+1))
			writePyString(b, key)
			b.WriteString(": ")
			writePy(b, t.values[key], depth+1)
		}
		b.WriteString("\n" + strings.Repeat("  ", depth) + "}")
	}
}

// writePyString writes s as Python's json.dumps does with ensure_ascii=True.
func writePyString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			// Python escapes everything outside printable ASCII (' '..'~'), astral characters as surrogate pairs
			switch {
			case r >= 0x20 && r <= 0x7e:
				b.WriteRune(r)
			case r >= 0x10000:
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(b, `\u%04x\u%04x`, hi, lo)
			default:
				fmt.Fprintf(b, `\u%04x`, r)
			}
		}
	}
	b.WriteByte('"')
}

// pyNumber renders a JSON number literal the way Python re-serializes what json.loads parsed: integers keep their
// digits (Python ints are unbounded), other numbers become floats printed with repr().
func pyNumber(n json.Number) string {
	s := string(n)
	if !strings.ContainsAny(s, ".eE") {
		if i, ok := new(big.Int).SetString(s, 10); ok {
			return i.String()
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return s
	}
	return pyFloatRepr(f)
}

// pyFloatRepr mirrors Python's float repr (as json.dumps uses): shortest round-trip digits, ".0" on integral
// values, exponent form when the exponent is < -4 or >= 16.
func pyFloatRepr(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case math.IsNaN(f):
		return "NaN"
	}
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	exp := int(math.Floor(math.Log10(math.Abs(f))))
	// The decimal exponent from the shortest repr (Log10 can be off by one near powers of ten)
	e := strconv.FormatFloat(f, 'e', -1, 64)
	if idx := strings.IndexByte(e, 'e'); idx >= 0 {
		if v, err := strconv.Atoi(e[idx+1:]); err == nil {
			exp = v
		}
	}
	if exp < -4 || exp >= 16 {
		mant, ex, _ := strings.Cut(e, "e")
		n, _ := strconv.Atoi(ex)
		sign := "+"
		if n < 0 {
			sign = "-"
			n = -n
		}
		return fmt.Sprintf("%se%s%02d", mant, sign, n)
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}
