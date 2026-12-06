// Package envelope is the single source of truth for the canonical response
// envelope that middleware.SingletonEnvelopeWrapper enforces at runtime and
// openapi.Wrapper mirrors in the generated spec. It has no dependency on
// either, so both can import it.
package envelope

import (
	"iter"
	"reflect"
	"sync"
	"sync/atomic"

	"github.com/labstack/echo/v4"
)

// CanonicalKeys are the top-level JSON keys that mark a body as already
// enveloped: Singleton[T] (data), CursorPage[T]/Envelope[T] (items) and the
// canonical error body (error).
var CanonicalKeys = [...]string{"data", "items", "error"}

// IsCanonicalKey reports whether k is a top-level key the wrapper leaves alone.
func IsCanonicalKey(k string) bool {
	for _, c := range CanonicalKeys {
		if k == c {
			return true
		}
	}
	return false
}

// HasCanonicalKey reports whether any of the top-level key names is canonical.
// An object body is passed through by the wrapper exactly when this is true;
// every other 2xx JSON body (object, array or primitive) is wrapped.
func HasCanonicalKey(names iter.Seq[string]) bool {
	for n := range names {
		if IsCanonicalKey(n) {
			return true
		}
	}
	return false
}

var enveloped sync.Map

// Mark records that routes registered on g from now on run behind the
// singleton envelope wrapper. Echo composes middleware at registration time,
// so the mark has the same timing: routes registered before Mark are not
// wrapped and are not treated as such.
func Mark(g *echo.Group) {
	if g != nil {
		enveloped.Store(g, struct{}{})
	}
}

// IsMarked reports whether routes registered on g now run behind the wrapper:
// g was marked with Mark or Inherit, or its middleware chain (which Echo copies
// into sub-groups) already holds the wrapper registered through RegisterWrapper,
// however it was mounted (g.Use(SingletonEnvelopeWrapper()) included).
func IsMarked(g *echo.Group) bool {
	if g == nil {
		return false
	}
	if _, ok := enveloped.Load(g); ok {
		return true
	}
	return chainHasWrapper(g)
}

var wrapperPC atomic.Uintptr

// RegisterWrapper tells the package which middleware function is the
// singleton envelope wrapper so IsMarked can recognize it in a group's chain.
// middleware calls it from init; every wrapper closure shares one code pointer.
func RegisterWrapper(mw echo.MiddlewareFunc) bool {
	wrapperPC.Store(reflect.ValueOf(mw).Pointer())
	return true
}

func chainHasWrapper(g *echo.Group) bool {
	pc := wrapperPC.Load()
	if pc == 0 {
		return false
	}
	f := reflect.ValueOf(g).Elem().FieldByName("middleware")
	if !f.IsValid() || f.Kind() != reflect.Slice {
		return false
	}
	for i := 0; i < f.Len(); i++ {
		if e := f.Index(i); e.Kind() == reflect.Func && !e.IsNil() && e.Pointer() == pc {
			return true
		}
	}
	return false
}

// Inherit marks child when parent is marked and returns child. Echo copies a
// group's middleware into groups created from it, so call this right after
// parent.Group(...) when the parent already mounted the wrapper.
func Inherit(parent, child *echo.Group) *echo.Group {
	if IsMarked(parent) {
		Mark(child)
	}
	return child
}
