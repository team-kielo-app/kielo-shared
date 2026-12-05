package openapi

import (
	"reflect"
	"sort"
)

type jsonField struct {
	field      reflect.StructField
	name       string
	opts       []string
	tagged     bool
	viaPointer bool
	index      []int
}

// jsonFields returns the fields encoding/json would put on the wire for
// struct type t: untagged embedded structs are flattened (through pointers
// too, whose promoted fields become optional), a json-tagged embed is an
// ordinary named field, and name conflicts resolve as in encoding/json
// (shallowest depth wins; a same-depth tie is won by the single tagged
// field, otherwise every contender is dropped). The same struct type
// embedded more than once at one depth counts as a conflict, so its fields
// are dropped. An embed whose type has a promoted MarshalJSON method (for
// example time.Time) makes encoding/json emit one opaque value for the whole
// outer struct; that is out of scope here and its fields are still flattened.
func jsonFields(t reflect.Type) []jsonField {
	type queued struct {
		typ        reflect.Type
		index      []int
		viaPointer bool
	}
	current := []queued{}
	next := []queued{{typ: t}}
	visited := map[reflect.Type]bool{}
	nextCount := map[reflect.Type]int{t: 1}
	var all []jsonField

	for len(next) > 0 {
		current, next = next, nil
		count := nextCount
		nextCount = map[reflect.Type]int{}
		for _, q := range current {
			if visited[q.typ] {
				continue
			}
			visited[q.typ] = true
			for i := 0; i < q.typ.NumField(); i++ {
				sf := q.typ.Field(i)
				if sf.Anonymous {
					ft := sf.Type
					if ft.Kind() == reflect.Pointer {
						ft = ft.Elem()
					}
					if !sf.IsExported() && ft.Kind() != reflect.Struct {
						continue
					}
				} else if !sf.IsExported() {
					continue
				}
				name, opts := splitJSONTag(sf.Tag.Get("json"))
				if sf.Tag.Get("json") == "-" {
					continue
				}
				index := append(append([]int{}, q.index...), i)
				ft := sf.Type
				isPtr := ft.Kind() == reflect.Pointer
				if isPtr {
					ft = ft.Elem()
				}
				if name != "" || !sf.Anonymous || ft.Kind() != reflect.Struct {
					tagged := name != ""
					if name == "" {
						name = sf.Name
					}
					jf := jsonField{
						field: sf, name: name, opts: opts, tagged: tagged,
						viaPointer: q.viaPointer, index: index,
					}
					all = append(all, jf)
					if count[q.typ] > 1 {
						all = append(all, jf)
					}
					continue
				}
				nextCount[ft]++
				if nextCount[ft] > 1 {
					continue
				}
				next = append(next, queued{typ: ft, index: index, viaPointer: q.viaPointer || isPtr})
			}
		}
	}

	sort.SliceStable(all, func(a, b int) bool {
		x, y := all[a], all[b]
		if x.name != y.name {
			return x.name < y.name
		}
		if len(x.index) != len(y.index) {
			return len(x.index) < len(y.index)
		}
		if x.tagged != y.tagged {
			return x.tagged
		}
		return indexLess(x.index, y.index)
	})

	var out []jsonField
	for i := 0; i < len(all); {
		j := i + 1
		for j < len(all) && all[j].name == all[i].name {
			j++
		}
		group := all[i:j]
		if len(group) == 1 || len(group[0].index) != len(group[1].index) || group[0].tagged != group[1].tagged {
			out = append(out, group[0])
		}
		i = j
	}
	sort.SliceStable(out, func(a, b int) bool { return indexLess(out[a].index, out[b].index) })
	return out
}

func indexLess(a, b []int) bool {
	for k := 0; k < len(a) && k < len(b); k++ {
		if a[k] != b[k] {
			return a[k] < b[k]
		}
	}
	return len(a) < len(b)
}
