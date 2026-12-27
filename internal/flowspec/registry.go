package flowspec

import "sync"

// Registry tracks active Flowspec rules and prevents duplicate injections.
// It holds copies: the rules it returns are snapshots.
// All methods are safe for concurrent use.
type Registry struct {
	mu    sync.RWMutex
	rules map[string]*entry
}

// entry is a rule in the registry. While held, an operation on the rule is in
// progress (approval, injection or withdrawal, all without the lock): it
// cannot be held again, replaced or reaped until Settle or Remove ends it.
type entry struct {
	rule FlowspecRule
	held bool
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{rules: make(map[string]*entry)}
}

// Add inserts rule into the registry, held: until Settle or Remove, it is not
// in GoBGP and is listed as dry-run. Add returns false (no-op) if a
// non-expired rule for the same CanonicalKey already exists.
func (r *Registry) Add(rule *FlowspecRule) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := rule.CanonicalKey()
	if e, ok := r.rules[key]; ok && (e.held || !e.rule.Expired()) {
		return false
	}
	e := &entry{rule: *rule, held: true}
	e.rule.DryRun = true
	r.rules[key] = e
	return true
}

// Hold starts an operation on the rule under key and returns the rule. It
// returns ErrNotFound if there is none, and ErrBusy if it is already held.
func (r *Registry) Hold(key string) (*FlowspecRule, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.rules[key]
	if !ok {
		return nil, ErrNotFound
	}
	if e.held {
		return nil, ErrBusy
	}
	e.held = true
	rule := e.rule
	return &rule, nil
}

// HoldExpired starts an operation on the rule under key if there is one that
// has expired and is not held. It reports whether it did.
func (r *Registry) HoldExpired(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.rules[key]
	if !ok || e.held || !e.rule.Expired() {
		return false
	}
	e.held = true
	return true
}

// Settle ends the operation on the rule under key, which is now in dry-run or
// not. It is a no-op if no rule with that key exists.
func (r *Registry) Settle(key string, dryRun bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.rules[key]; ok {
		e.rule.DryRun = dryRun
		e.held = false
	}
}

// Remove deletes the rule with the given key from the registry. It is a
// no-op if no rule with that key exists.
func (r *Registry) Remove(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.rules, key)
}

// Get returns the rule stored under key, or nil if none is present.
func (r *Registry) Get(key string) *FlowspecRule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.rules[key]
	if !ok {
		return nil
	}
	rule := e.rule
	return &rule
}

// Expired returns a snapshot of all rules whose TTL has elapsed.
func (r *Registry) Expired() []*FlowspecRule {
	return r.snapshot(true)
}

// Active returns a snapshot of all rules whose TTL has not elapsed.
func (r *Registry) Active() []*FlowspecRule {
	return r.snapshot(false)
}

func (r *Registry) snapshot(expired bool) []*FlowspecRule {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*FlowspecRule
	for _, e := range r.rules {
		if e.rule.Expired() == expired {
			rule := e.rule
			out = append(out, &rule)
		}
	}
	return out
}

// Len returns the number of non-expired (active) rules in the registry.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := 0
	for _, e := range r.rules {
		if !e.rule.Expired() {
			n++
		}
	}
	return n
}
