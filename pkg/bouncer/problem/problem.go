// Package problem reads and writes RFC 9457 problem details, the body
// Bouncer returns for every HTTP error it writes.
package problem

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"sort"
)

// ContentType is the media type of a problem in JSON.
const ContentType = "application/problem+json"

// Blank is the type of a problem with no more meaning than its status.
const Blank = "about:blank"

// Problem is an RFC 9457 problem details object.
type Problem struct {
	// Type is a URI that names the kind of problem. Empty is Blank.
	Type string
	// Title is a short summary of the kind of problem.
	Title  string
	Status int
	// Detail explains this occurrence.
	Detail string
	// Extensions are extra members, flattened into the object.
	Extensions map[string]any
}

// reserved are the standard members, which an extension may not replace.
var reserved = map[string]bool{"type": true, "title": true, "status": true, "detail": true, "instance": true}

// ErrInvalidName is returned for an extension name that is reserved or
// breaks RFC 9457's naming advice.
var ErrInvalidName = errors.New("invalid extension name")

// ValidName reports whether name may be an extension member: not a
// standard member, starting with a letter, only ASCII letters, digits, and
// underscores, and at least three characters long.
func ValidName(name string) error {
	if reserved[name] {
		return fmt.Errorf("%w: %q is a standard member", ErrInvalidName, name)
	}
	if len(name) < 3 {
		return fmt.Errorf("%w: %q is shorter than 3 characters", ErrInvalidName, name)
	}
	for i, c := range name {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if i == 0 && !letter {
			return fmt.Errorf("%w: %q does not start with a letter", ErrInvalidName, name)
		}
		if !letter && (c < '0' || c > '9') && c != '_' {
			return fmt.Errorf("%w: %q has a character other than a letter, digit, or underscore", ErrInvalidName, name)
		}
	}
	return nil
}

// MarshalJSON writes the standard members, then the extensions sorted by
// name. It fails on an extension with an invalid name.
func (p Problem) MarshalJSON() ([]byte, error) {
	typ := p.Type
	if typ == "" {
		typ = Blank
	}
	std, err := json.Marshal(struct {
		Type   string `json:"type"`
		Title  string `json:"title,omitempty"`
		Status int    `json:"status,omitempty"`
		Detail string `json:"detail,omitempty"`
	}{typ, p.Title, p.Status, p.Detail})
	if err != nil {
		return nil, fmt.Errorf("problem: %w", err)
	}
	if len(p.Extensions) == 0 {
		return std, nil
	}
	names := make([]string, 0, len(p.Extensions))
	for name := range p.Extensions {
		err := ValidName(name)
		if err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	sort.Strings(names)
	var b bytes.Buffer
	b.Write(std[:len(std)-1])
	for _, name := range names {
		v, err := json.Marshal(p.Extensions[name])
		if err != nil {
			return nil, fmt.Errorf("problem extension %s: %w", name, err)
		}
		k, _ := json.Marshal(name)
		b.WriteByte(',')
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// ErrNotObject is returned when a problem body is not a JSON object.
var ErrNotObject = errors.New("problem is not a JSON object")

// UnmarshalJSON reads the standard members and collects every other member
// into Extensions. As RFC 9457 requires, a standard member whose value has
// the wrong type is ignored, as if it were absent. A missing type is Blank.
// A body that is not a JSON object fails.
func (p *Problem) UnmarshalJSON(data []byte) error {
	if t := bytes.TrimSpace(data); len(t) == 0 || t[0] != '{' {
		return ErrNotObject
	}
	var members map[string]json.RawMessage
	err := json.Unmarshal(data, &members)
	if err != nil {
		return fmt.Errorf("problem: %w", err)
	}
	out := Problem{Type: Blank}
	for name, raw := range members {
		var dst any
		switch name {
		case "type":
			dst = &out.Type
		case "title":
			dst = &out.Title
		case "status":
			dst = &out.Status
		case "detail":
			dst = &out.Detail
		case "instance":
			continue
		default:
			var v any
			err := json.Unmarshal(raw, &v)
			if err != nil {
				return fmt.Errorf("problem extension %s: %w", name, err)
			}
			if out.Extensions == nil {
				out.Extensions = map[string]any{}
			}
			out.Extensions[name] = v
			continue
		}
		// A value of the wrong type leaves the member as it was. A failed
		// decode writes nothing to dst for these scalar types.
		_ = json.Unmarshal(raw, dst)
	}
	*p = out
	return nil
}

// Write sends p as the response, with its status. A zero status is 500.
func Write(w http.ResponseWriter, p Problem) error {
	body, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal problem: %w", err)
	}
	status := p.Status
	if status == 0 {
		status = http.StatusInternalServerError
	}
	h := w.Header()
	h.Set("Content-Type", ContentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Del("Content-Length")
	w.WriteHeader(status)
	_, err = w.Write(append(body, '\n'))
	if err != nil {
		return fmt.Errorf("write problem: %w", err)
	}
	return nil
}

// Parse reads a problem from a response's content type and body. It
// reports false when the body is not a problem.
func Parse(contentType string, body []byte) (Problem, bool) {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil || mt != ContentType {
		return Problem{}, false
	}
	var p Problem
	err = json.Unmarshal(body, &p)
	if err != nil {
		return Problem{}, false
	}
	return p, true
}
