// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"encoding/json"
	"math"
	"reflect"
	"sort"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

// bpIntFromAny mirrors the TypeScript/Python integer check: any numeric value
// whose mathematical value is an integer (JS Number.isInteger) is accepted.
func bpIntFromAny(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int8:
		return int(n), true
	case int16:
		return int(n), true
	case int32:
		return int(n), true
	case int64:
		return int(n), true
	case uint:
		if uint64(n) > uint64(math.MaxInt) {
			return 0, false
		}
		return int(n), true
	case uint8:
		return int(n), true
	case uint16:
		return int(n), true
	case uint32:
		return int(n), true
	case uint64:
		if n > uint64(math.MaxInt) {
			return 0, false
		}
		return int(n), true
	case float64:
		return bpFloatToInt(n)
	case float32:
		return bpFloatToInt(float64(n))
	case core.PyFloat:
		return bpFloatToInt(float64(n))
	}
	return 0, false
}

func bpFloatToInt(f float64) (int, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return 0, false
	}
	if f < -9.0e18 || f > 9.0e18 {
		return 0, false
	}
	return int(f), true
}

// bpFiniteNumber mirrors JS `typeof value === "number" && Number.isFinite(value)`.
func bpFiniteNumber(v any) (float64, bool) {
	var f float64
	switch n := v.(type) {
	case int:
		f = float64(n)
	case int8:
		f = float64(n)
	case int16:
		f = float64(n)
	case int32:
		f = float64(n)
	case int64:
		f = float64(n)
	case uint:
		f = float64(n)
	case uint8:
		f = float64(n)
	case uint16:
		f = float64(n)
	case uint32:
		f = float64(n)
	case uint64:
		f = float64(n)
	case float64:
		f = n
	case float32:
		f = float64(n)
	case core.PyFloat:
		f = float64(n)
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// bpAsMap accepts a plain JSON object mapping.
func bpAsMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		if m == nil {
			return nil, false
		}
		return m, true
	case map[string]string:
		if m == nil {
			return nil, false
		}
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[k] = val
		}
		return out, true
	}
	return nil, false
}

// bpAsList accepts any slice/array other than byte slices (the TS analogue of
// Array.isArray, with Uint8Array excluded).
func bpAsList(v any) ([]any, bool) {
	if v == nil {
		return nil, false
	}
	if _, isBytes := v.([]byte); isBytes {
		return nil, false
	}
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array {
		return nil, false
	}
	if rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() == reflect.Uint8 {
		return nil, false
	}
	out := make([]any, rv.Len())
	for i := 0; i < rv.Len(); i++ {
		out[i] = rv.Index(i).Interface()
	}
	return out, true
}

func bpSamePublic(a, b *HybridPublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	return core.ConstantTimeEqual(a.Classical, b.Classical) &&
		core.ConstantTimeEqual(a.PQC, b.PQC)
}

func bpSortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func bpContainsString(list []string, needle string) bool {
	for _, item := range list {
		if item == needle {
			return true
		}
	}
	return false
}

func bpUniqueSorted(list []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(list))
	for _, item := range list {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	sort.Strings(out)
	return out
}

// bpValuesEqual compares JSON-ish values with numeric coercion so int and
// int64/PyFloat representations from fixtures compare equal.
func bpValuesEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if ai, ok := bpIntFromAny(a); ok {
		if bi, ok2 := bpIntFromAny(b); ok2 {
			return ai == bi
		}
	}
	return reflect.DeepEqual(a, b)
}
