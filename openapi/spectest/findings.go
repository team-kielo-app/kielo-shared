package spectest

import (
	"fmt"
	"sort"
)

// Check names, used as the first part of a baseline key.
const (
	NameParity    = "parity"
	NameTyped     = "typed-response"
	NameEnvelope  = "envelope"
	NameErrorDecl = "error-responses"
	NameNulls     = "nulls-on-wire"
)

// Finding is one violation. Check and Op identify it in the baseline; Kind and
// Detail explain it.
type Finding struct {
	Check  string
	Op     string
	Kind   string
	Detail string
}

func (f Finding) key() string { return f.Check + " " + f.Op + " " + f.Kind }

func (f Finding) String() string {
	return fmt.Sprintf("[%s] %s: %s (%s)", f.Check, f.Op, f.Kind, f.Detail)
}

func sortFindings(fs []Finding) []Finding {
	sort.Slice(fs, func(i, j int) bool { return fs[i].key() < fs[j].key() })
	return fs
}
