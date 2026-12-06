package spectest

import (
	"fmt"

	"github.com/team-kielo-app/kielo-shared/openapi"
)

// KindNullOnWire is the nulls-on-wire finding: a response field that encodes as
// null (through jsonx, the installed serializer) while its schema is non-null.
const KindNullOnWire = "null-on-wire"

// CheckNulls reports every response-reachable field that is null on the wire
// where the spec promises a value. Fix the type (a pointer, omitempty, or
// kielo:"nullable" when null is the honest answer); baseline only what cannot
// be fixed. The shared baseline is shrink-only: -spectest.update is refused
// under CI.
func CheckNulls(reg *openapi.Registry) []Finding {
	var out []Finding
	for _, n := range reg.NullsOnWire() {
		out = append(out, Finding{
			Check: NameNulls,
			Op:    n.Type + "." + n.Path,
			Kind:  KindNullOnWire,
			Detail: fmt.Sprintf("%s.%s encodes as null but its schema is non-null; tag it kielo:\"nullable\", "+
				"make it a pointer or add omitempty", n.Type, n.Path),
		})
	}
	return out
}
