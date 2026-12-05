package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Canonical builds deterministic length-prefixed binary signing and digest inputs
// using 64-bit big-endian integer framing (U64BE).
type Canonical []byte

// NewCanonical returns a Canonical buffer initialized with an immutable domain tag.
func NewCanonical(domainTag string) Canonical {
	return Canonical(domainTag)
}

// Number appends a 64-bit unsigned integer in big-endian byte order.
func (b *Canonical) Number(v uint64) {
	*b = binary.BigEndian.AppendUint64(*b, v)
}

// Blob appends a U64BE byte-length prefix followed by the raw slice bytes.
func (b *Canonical) Blob(v []byte) {
	b.Number(uint64(len(v)))
	*b = append(*b, v...)
}

// Text appends a U64BE UTF-8 byte-length prefix followed by the string bytes.
func (b *Canonical) Text(v string) {
	b.Blob([]byte(v))
}

// DecodeStrictJSON decodes a single JSON object while rejecting invalid UTF-8,
// unknown fields, duplicate or uppercase object keys at any depth, excessive
// nesting (> 8 levels), and trailing bytes.
func DecodeStrictJSON(raw []byte, out any) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid UTF-8 JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := validateUniqueLowercaseKeys(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(out)
}

func validateUniqueLowercaseKeys(d *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("JSON nesting too deep")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		if depth == 0 {
			return errors.New("JSON object required")
		}
		return nil
	}
	switch delim {
	case '{':
		keys := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || keys[name] || name != strings.ToLower(name) {
				return errors.New("duplicate or non-lowercase JSON key")
			}
			keys[name] = true
			if err := validateUniqueLowercaseKeys(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		if depth == 0 {
			return errors.New("JSON object required")
		}
		for d.More() {
			if err := validateUniqueLowercaseKeys(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	_, err = d.Token()
	return err
}
