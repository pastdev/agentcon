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
	// The walk spends from budget as it copies, so a graph that shares
	// references stops before its expansion grows past the limit.
	b := &budget{left: maxExtensionSize}
	err := b.spend(2)
	if err != nil {
		return nil, fmt.Errorf("extensions: %w", err)
	}
	for _, k := range keys {
		err := problem.ValidName(k)
		if err == nil && k == "denied_by" {
			err = errors.New(`"denied_by" is set by Bouncer`)
		}
		if err != nil {
			return nil, fmt.Errorf("extensions: %w", err)
		}
		err = b.spend(len(k) + 3)
		if err != nil {
			return nil, fmt.Errorf("extensions: %w", err)
		}
		val, err := jsonData(o.Get(k), map[*goja.Object]bool{o: true}, 1, b)
		if err != nil {
			return nil, fmt.Errorf("extensions.%s: %w", k, err)
		}
		out[k] = val
	}
	// The budget is a lower bound, so the encoded size decides.
	enc, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("extensions: %w", err)
	}
	if len(enc) > maxExtensionSize {
		return nil, fmt.Errorf("extensions are %d bytes as JSON, over the %d byte limit", len(enc), maxExtensionSize)
	}
	return out, nil
}

// budget bounds the JSON a walk may copy. Each value spends a lower bound
// on its encoded length, which escaping only makes longer, so a value
// that fits the limit never runs out.
type budget struct {
	left int
}

func (b *budget) spend(n int) error {
	b.left -= n
	if b.left < 0 {
		return fmt.Errorf("extensions are over the %d byte limit as JSON", maxExtensionSize)
	}
	return nil
}

// jsonData converts a JS value to JSON data. It rejects anything JSON
// cannot carry as is: undefined, functions, symbols, bigints, non-finite
// numbers, objects other than plain objects and arrays, and cycles.
// seen holds the objects on the current path. Each value spends from b
// before it is copied.
func jsonData(v goja.Value, seen map[*goja.Object]bool, depth int, b *budget) (any, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("nested deeper than %d levels", maxJSONDepth)
	}
	if v == nil || goja.IsUndefined(v) {
		return nil, errors.New("undefined is not JSON")
	}
	if goja.IsNull(v) {
		return nil, b.spend(4)
	}
	o, ok := v.(*goja.Object)
	if !ok {
		switch x := v.Export().(type) {
		case string:
			return x, b.spend(len(x) + 2)
		case bool, int64:
			return x, b.spend(1)
		case float64:
			if math.IsNaN(x) || math.IsInf(x, 0) {
				return nil, fmt.Errorf("%v is not JSON", x)
			}
			return x, b.spend(1)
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
		err := b.spend(2)
		if err != nil {
			return nil, err
		}
		n := int(o.Get("length").ToInteger())
		// Each element spends at least 1, so a long sparse array stops
		// before it allocates past the limit.
		if n > b.left {
			return nil, b.spend(n)
		}
		out := make([]any, n)
		for idx := range n {
			val, err := jsonData(o.Get(fmt.Sprint(idx)), seen, depth+1, b)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", idx, err)
			}
			out[idx] = val
		}
		return out, nil
	case "Object":
		err := b.spend(2)
		if err != nil {
			return nil, err
		}
		out := map[string]any{}
		for _, k := range o.Keys() {
			err := b.spend(len(k) + 3)
			if err != nil {
				return nil, err
			}
			val, err := jsonData(o.Get(k), seen, depth+1, b)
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
