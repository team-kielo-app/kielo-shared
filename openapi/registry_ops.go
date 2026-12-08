package openapi

// IsEnveloped reports whether the operation registered as method and full spec
// path sits behind the singleton envelope wrapper. spectest uses it to decide
// which operations the envelope-truth check applies to.
func (r *Registry) IsEnveloped(method, path string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rt := range r.routes {
		if rt.method == method && rt.path == path {
			return rt.enveloped
		}
	}
	return false
}

// IsSelfEnveloped reports whether the operation registered as method and full
// spec path was declared Route.SelfEnveloped: its handler writes the singleton
// envelope itself. spectest uses it to accept an explicit Singleton there.
func (r *Registry) IsSelfEnveloped(method, path string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rt := range r.routes {
		if rt.method == method && rt.path == path {
			return rt.selfEnveloped
		}
	}
	return false
}
