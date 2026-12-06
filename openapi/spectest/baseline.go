package spectest

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var updateFlag = flag.Bool("spectest.update", false, "rewrite the spectest baseline to match the current findings")

// ReasonRequiredKind is the envelope finding that is legitimate only when the
// handler wraps itself, so its baseline entry must say why.
const ReasonRequiredKind = "explicit-singleton-over-canonical-key"

// BaselineVersion is the baseline file format version.
const BaselineVersion = 1

// Entry is one accepted finding.
type Entry struct {
	Check  string `json:"check"`
	Op     string `json:"op"`
	Kind   string `json:"kind"`
	Reason string `json:"reason,omitempty"`
}

func (e Entry) key() string { return e.Check + " " + e.Op + " " + e.Kind }

// Baseline is the on-disk ratchet file.
type Baseline struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

// LoadBaseline reads path; a missing file is an empty baseline.
func LoadBaseline(path string) (Baseline, error) {
	b := Baseline{Version: BaselineVersion}
	raw, err := os.ReadFile(path) //nolint:gosec // test-supplied path
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return b, err
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return b, fmt.Errorf("spectest: parse %s: %w", path, err)
	}
	return b, nil
}

// Save writes the baseline with sorted entries and a trailing newline.
func (b Baseline) Save(path string) error {
	b.Version = BaselineVersion
	sort.Slice(b.Entries, func(i, j int) bool { return b.Entries[i].key() < b.Entries[j].key() })
	if b.Entries == nil {
		b.Entries = []Entry{}
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

// Diff splits findings against the baseline: fresh findings are not in it,
// stale entries no longer correspond to any finding, and missingReason lists
// entries that need a reason and have none.
func (b Baseline) Diff(findings []Finding) (fresh []Finding, stale, missingReason []Entry) {
	have := map[string]Entry{}
	for _, e := range b.Entries {
		have[e.key()] = e
	}
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.key()] = true
		e, ok := have[f.key()]
		if !ok {
			fresh = append(fresh, f)
		} else if f.Kind == ReasonRequiredKind && strings.TrimSpace(e.Reason) == "" {
			missingReason = append(missingReason, e)
		}
	}
	for _, e := range b.Entries {
		if !seen[e.key()] {
			stale = append(stale, e)
		}
	}
	return fresh, stale, missingReason
}

func updating() bool { return *updateFlag || os.Getenv("SPECTEST_UPDATE") == "1" } // env-undocumented-exempt: developer test flag read only by spectest runs

// AssertBaseline fails t on a finding missing from the baseline file, on a
// baseline entry with no matching finding, and on a missing required reason.
// With -spectest.update or SPECTEST_UPDATE=1 it rewrites the file instead,
// keeping existing reasons.
func AssertBaseline(t testing.TB, path string, findings []Finding) {
	t.Helper()
	base, err := LoadBaseline(path)
	if err != nil {
		t.Fatal(err)
	}
	if updating() {
		if os.Getenv("CI") != "" { // env-undocumented-exempt: injected by CI systems, never set by operators
			t.Errorf("spectest: baseline update requested with CI set; rewrite %s locally and commit the diff", path)
			return
		}
		reasons := map[string]string{}
		for _, e := range base.Entries {
			reasons[e.key()] = e.Reason
		}
		next := Baseline{}
		written := map[string]bool{}
		for _, f := range findings {
			if written[f.key()] {
				continue
			}
			written[f.key()] = true
			next.Entries = append(next.Entries, Entry{Check: f.Check, Op: f.Op, Kind: f.Kind, Reason: reasons[f.key()]})
		}
		if err := next.Save(path); err != nil {
			t.Fatal(err)
		}
		t.Logf("spectest: rewrote %s with %d entries", path, len(next.Entries))
		return
	}
	fresh, stale, noReason := base.Diff(findings)
	var msg strings.Builder
	for _, f := range fresh {
		fmt.Fprintf(&msg, "\n  NEW    %s", f)
	}
	for _, e := range stale {
		fmt.Fprintf(&msg, "\n  STALE  [%s] %s: %s no longer happens; delete it from the baseline", e.Check, e.Op, e.Kind)
	}
	for _, e := range noReason {
		fmt.Fprintf(&msg, "\n  REASON [%s] %s: %s needs a non-empty \"reason\" (why the handler wraps itself)", e.Check, e.Op, e.Kind)
	}
	if msg.Len() == 0 {
		return
	}
	t.Errorf("spec coverage differs from %s:%s\n\n"+
		"NEW: fix the route or spec, do not baseline new debt. STALE: you fixed it, so remove the entry.\n"+
		"To rewrite the baseline after fixing, run this test with -spectest.update (or SPECTEST_UPDATE=1) and review the diff.",
		path, msg.String())
}
