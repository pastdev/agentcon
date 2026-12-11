package jsfilter

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"unicode/utf8"

	"github.com/dop251/goja"

	"github.com/pastdev/agentcon/internal/bouncer/chain"
	"github.com/pastdev/agentcon/pkg/bouncer/problem"
)

// Limits on what deny() accepts.
const (
	maxTitleLen      = 200
	maxExtensionSize = 8 << 10
	maxJSONDepth     = 64
)

// denyKey holds the checked denial on the object deny() returns.
const denyKey = "__bouncer_denial"

// newDenial checks deny()'s arguments and returns the denial they
// describe. An invalid option panics with a TypeError, so the filter's
// mistake surfaces where it was made.
func (i *instance) newDenial(call goja.FunctionCall) *chain.Denial {
	vm := i.vm
	d := &chain.Denial{By: i.f.name, Reason: "denied", Status: http.StatusForbidden}
	if a := call.Argument(0); !goja.IsUndefined(a) {
		d.Reason = a.String()
	}
	opts, ok := call.Argument(1).(*goja.Object)
	if !ok {
		return d
	}
	if s := opts.Get("status"); s != nil && !goja.IsUndefined(s) {
		if n := s.ToInteger(); n >= 400 && n < 600 {
			d.Status = int(n)
		}
	}
	typ, err := stringOpt(opts, "type")
	if err != nil {
		panic(vm.NewTypeError("deny: " + err.Error()))
	}
	if typ != "" && typ != problem.Blank {
		u, err := url.Parse(typ)
		if err != nil || !u.IsAbs() {
			panic(vm.NewTypeError(fmt.Sprintf("deny: type %q is not an absolute URI or %s", typ, problem.Blank)))
		}
	}
	d.Type = typ
	title, err := stringOpt(opts, "title")
	if err != nil {
		panic(vm.NewTypeError("deny: " + err.Error()))
	}
	if title != "" {
		if typ == "" || typ == problem.Blank {
			panic(vm.NewTypeError("deny: title needs a type other than " + problem.Blank))
		}
		if utf8.RuneCountInString(title) > maxTitleLen {
			panic(vm.NewTypeError(fmt.Sprintf("deny: title is longer than %d characters", maxTitleLen)))
		}
	}
	d.Title = title
	ext, err := extensionsOpt(opts.Get("extensions"))
	if err != nil {
		panic(vm.NewTypeError("deny: " + err.Error()))
	}
	d.Extensions = ext
	return d
}

// stringOpt returns a string option, or "" when it is unset.
func stringOpt(o *goja.Object, name string) (string, error) {
	v := o.Get(name)
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return "", nil
	}
	s, ok := v.Export().(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", name)
	}
	return s, nil
}

// extensionsOpt checks deny()'s extensions and converts them to JSON data.
func extensionsOpt(v goja.Value) (map[string]any, error) {
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return nil, nil
	}
	o, ok := v.(*goja.Object)
	if !ok || o.ClassName() != "Object" {
		return nil, errors.New("extensions must be a plain object")
	}
	keys := o.Keys()
	if len(keys) == 0 {
		return nil, nil
	}
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		err := problem.ValidName(k)
		if err == nil && k == "denied_by" {
			err = errors.New(`"denied_by" is set by Bouncer`)
		}
		if err != nil {
			return nil, fmt.Errorf("extensions: %w", err)
		}
		val, err := jsonData(o.Get(k), map[*goja.Object]bool{o: true}, 1)
		if err != nil {
			return nil, fmt.Errorf("extensions.%s: %w", k, err)
		}
		out[k] = val
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("extensions: %w", err)
	}
	if len(b) > maxExtensionSize {
		return nil, fmt.Errorf("extensions are %d bytes as JSON, over the %d byte limit", len(b), maxExtensionSize)
	}
	return out, nil
}

// jsonData converts a JS value to JSON data. It rejects anything JSON
// cannot carry as is: undefined, functions, symbols, bigints, non-finite
// numbers, objects other than plain objects and arrays, and cycles.
// seen holds the objects on the current path.
func jsonData(v goja.Value, seen map[*goja.Object]bool, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("nested deeper than %d levels", maxJSONDepth)
	}
	if v == nil || goja.IsUndefined(v) {
		return nil, errors.New("undefined is not JSON")
	}
	if goja.IsNull(v) {
		return nil, nil
	}
	o, ok := v.(*goja.Object)
	if !ok {
		switch x := v.Export().(type) {
		case bool, string, int64:
			return x, nil
		case float64:
			if math.IsNaN(x) || math.IsInf(x, 0) {
				return nil, fmt.Errorf("%v is not JSON", x)
			}
			return x, nil
		}
		return nil, fmt.Errorf("a %s is not JSON", v.ExportType())
	}
	if _, isFunc := goja.AssertFunction(o); isFunc {
		return nil, errors.New("a function is not JSON")
	}
	if seen[o] {
		return nil, errors.New("a cycle is not JSON")
	}
	seen[o] = true
	defer delete(seen, o)
	switch o.ClassName() {
	case "Array":
		n := int(o.Get("length").ToInteger())
		out := make([]any, n)
		for idx := range n {
			val, err := jsonData(o.Get(fmt.Sprint(idx)), seen, depth+1)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", idx, err)
			}
			out[idx] = val
		}
		return out, nil
	case "Object":
		out := map[string]any{}
		for _, k := range o.Keys() {
			val, err := jsonData(o.Get(k), seen, depth+1)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			out[k] = val
		}
		return out, nil
	}
	return nil, fmt.Errorf("a %s is not JSON", o.ClassName())
}

// denialResponse copies the denial deny() checked into a fresh response,
// so a decision a filter reuses never shares state between requests.
func denialResponse(d *chain.Denial) *chain.Response {
	c := *d
	return &chain.Response{Status: c.Status, Denial: &c}
}
