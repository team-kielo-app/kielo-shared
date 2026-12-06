package pagination

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewSingletonNormalizesNilCollections(t *testing.T) {
	type obj struct {
		A string `json:"a"`
	}
	cases := map[string]struct {
		got  any
		want string
	}{
		"nil slice":  {NewSingleton([]obj(nil)), `{"data":[]}`},
		"nil map":    {NewSingleton(map[string]obj(nil)), `{"data":{}}`},
		"nil in any": {NewSingleton(any([]obj(nil))), `{"data":[]}`},
		"filled":     {NewSingleton([]obj{{A: "x"}}), `{"data":[{"a":"x"}]}`},
		"struct":     {NewSingleton(obj{A: "x"}), `{"data":{"a":"x"}}`},
		"nil ptr":    {NewSingleton((*obj)(nil)), `{"data":null}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			b, err := json.Marshal(tc.got)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(b))
		})
	}
}
