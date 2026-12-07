package jsonx_test

import (
	"encoding/json"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/team-kielo-app/kielo-shared/jsonx"
)

type fzLeaf struct {
	Name  string            `json:"name"`
	Tags  []string          `json:"tags"`
	Attrs map[string]string `json:"attrs,omitempty"`
	Hint  *string           `json:"hint"`
	Keep  []int             `json:"keep,omitzero"`
}

type fzNode struct {
	ID       int                `json:"id"`
	Leaves   []fzLeaf           `json:"leaves"`
	ByKey    map[string]fzLeaf  `json:"by_key"`
	Children []*fzNode          `json:"children"`
	Grid     [][]int            `json:"grid"`
	Any      any                `json:"any"`
	Optional *[]string          `json:"optional"`
	Nullable []string           `json:"nullable" kielo:"nullable"`
	Lists    map[string][]int   `json:"lists"`
	Extra    map[string]fzLeaf  `json:"extra,omitempty"`
	Pointers map[string]*fzLeaf `json:"pointers"`
}

// buildTwin builds the same random value twice from one seed. With empty
// false, collections that jsonx rewrites are nil; with empty true they are
// empty. Collections jsonx must keep nil are nil in both twins.
func buildTwin(seed int64, empty bool) *fzNode {
	g := &twinGen{r: rand.New(rand.NewSource(seed)), empty: empty} //nolint:gosec // seeded for reproducible twins, not a security decision
	return g.node(3)
}

type twinGen struct {
	r     *rand.Rand
	empty bool
}

func (g *twinGen) nilOrEmptyStrings() []string {
	if g.empty {
		return []string{}
	}
	return nil
}

func (g *twinGen) strings() []string {
	if g.r.Intn(3) == 0 {
		return g.nilOrEmptyStrings()
	}
	out := make([]string, 1+g.r.Intn(3))
	for i := range out {
		out[i] = string(rune('a' + g.r.Intn(26)))
	}
	return out
}

func (g *twinGen) ints() []int {
	if g.r.Intn(3) == 0 {
		if g.empty {
			return []int{}
		}
		return nil
	}
	return []int{g.r.Intn(9), g.r.Intn(9)}
}

func (g *twinGen) leaf() fzLeaf {
	l := fzLeaf{Name: string(rune('A' + g.r.Intn(26))), Tags: g.strings()}
	if g.r.Intn(2) == 0 {
		l.Attrs = map[string]string{"k": "v"}
	}
	if g.r.Intn(2) == 0 {
		s := "hint"
		l.Hint = &s
	}
	if g.r.Intn(2) == 0 {
		l.Keep = []int{1}
	}
	return l
}

func (g *twinGen) node(depth int) *fzNode {
	n := &fzNode{ID: g.r.Intn(100)}
	if g.r.Intn(2) == 0 {
		for i := 0; i < g.r.Intn(3); i++ {
			n.Leaves = append(n.Leaves, g.leaf())
		}
	}
	if n.Leaves == nil && g.empty {
		n.Leaves = []fzLeaf{}
	}
	n.ByKey = map[string]fzLeaf{}
	if g.r.Intn(2) == 0 {
		n.ByKey["x"] = g.leaf()
	} else if !g.empty {
		n.ByKey = nil
	}
	if depth > 0 && g.r.Intn(2) == 0 {
		n.Children = []*fzNode{g.node(depth - 1), nil}
	} else if g.empty {
		n.Children = []*fzNode{}
	}
	n.Grid = [][]int{g.ints(), g.ints()}
	switch g.r.Intn(3) {
	case 0:
		n.Any = g.strings()
	case 1:
		n.Any = g.leaf()
	}
	switch g.r.Intn(3) {
	case 0:
		var nilList []string
		n.Optional = &nilList
	case 1:
		list := []string{"z"}
		n.Optional = &list
	}
	n.Lists = map[string][]int{"a": g.ints()}
	if g.r.Intn(2) == 0 {
		n.Pointers = map[string]*fzLeaf{"p": nil}
	} else {
		l := g.leaf()
		n.Pointers = map[string]*fzLeaf{"p": &l}
	}
	if g.empty && n.Pointers == nil {
		n.Pointers = map[string]*fzLeaf{}
	}
	return n
}

func checkSeed(t *testing.T, seed int64) {
	t.Helper()
	nilTwin, emptyTwin := buildTwin(seed, false), buildTwin(seed, true)
	want, err := json.Marshal(emptyTwin)
	require.NoError(t, err)
	before := deepDumpOf(nilTwin)
	got, err := jsonx.Marshal(nilTwin)
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(got), "seed %d", seed)
	require.Equal(t, before, deepDumpOf(nilTwin), "input mutated, seed %d", seed)
}

func TestDifferentialAgainstEncodingJSON(t *testing.T) {
	for seed := int64(0); seed < 3000; seed++ {
		checkSeed(t, seed)
	}
}

func FuzzDifferential(f *testing.F) {
	for _, s := range []int64{0, 1, 7, 99, 12345} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, seed int64) { checkSeed(t, seed) })
}

// A value with no nil collection anywhere must come out byte for byte as
// encoding/json writes it.
func TestNullFreeValuesAreByteIdentical(t *testing.T) {
	for seed := int64(0); seed < 3000; seed++ {
		v := buildTwin(seed, true)
		stripNullables(v)
		want, err := json.Marshal(v)
		require.NoError(t, err)
		got, err := jsonx.Marshal(v)
		require.NoError(t, err)
		require.Equal(t, string(want), string(got), "seed %d", seed)
	}
}

func stripNullables(n *fzNode) {
	if n == nil {
		return
	}
	n.Nullable = []string{}
	for _, c := range n.Children {
		stripNullables(c)
	}
}

func deepDumpOf(v any) string { return deepDump(reflectValue(v)) }
