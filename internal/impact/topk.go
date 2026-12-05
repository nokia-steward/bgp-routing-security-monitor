package impact

import "slices"

// DefaultTopKCounters is how many keys a top list's counter tracks. A reset
// can move a million routes with as many distinct prefixes: exact per-prefix
// counts measured 69 MiB at the lab's 915k prefixes, against about 150 KiB
// for 1024 counters (design/rtr-impact.md, gap G5).
const DefaultTopKCounters = 1024

// topK is a space-saving counter (Metwally, Agrawal, El Abbadi, 2005): it
// tracks at most k keys, and a key that arrives when it is full replaces the
// key with the lowest count, inheriting that count. A key's count is never
// below its true count, and at most its err above it; every key whose true
// count is above the smallest count is tracked. Until the first eviction
// every count is exact (Approximate is false).
//
// Each tracked key carries a value of type V, which update changes on every
// Add of the key; an evicted key's value is dropped and the newcomer's starts
// from the zero value.
//
// The entries form a min-heap on count, so Add is O(log k).
type topK[K comparable, V any] struct {
	k       int
	idx     map[K]int // key -> position in heap
	heap    []topEntry[K, V]
	evicted bool
}

type topEntry[K comparable, V any] struct {
	key   K
	val   V
	count int
	err   int
}

func newTopK[K comparable, V any](k int) *topK[K, V] {
	if k < 1 {
		k = 1
	}
	return &topK[K, V]{k: k, idx: make(map[K]int)}
}

// Add counts n more for key and, if update is not nil, passes it the key's
// value.
func (t *topK[K, V]) Add(key K, n int, update func(*V)) {
	if i, ok := t.idx[key]; ok {
		t.heap[i].count += n
		if update != nil {
			update(&t.heap[i].val)
		}
		t.down(i)
		return
	}
	if len(t.heap) < t.k {
		t.heap = append(t.heap, topEntry[K, V]{key: key, count: n})
		i := len(t.heap) - 1
		t.idx[key] = i
		if update != nil {
			update(&t.heap[i].val)
		}
		t.up(i)
		return
	}
	// Full: the newcomer takes the smallest count's place.
	min := &t.heap[0]
	delete(t.idx, min.key)
	var zero V
	*min = topEntry[K, V]{key: key, val: zero, count: min.count + n, err: min.count}
	t.idx[key] = 0
	t.evicted = true
	if update != nil {
		update(&min.val)
	}
	t.down(0)
}

// Approximate reports whether a key was ever evicted: counts may be
// overestimates, by up to their err.
func (t *topK[K, V]) Approximate() bool { return t.evicted }

// Len is how many keys are tracked.
func (t *topK[K, V]) Len() int { return len(t.heap) }

// Top returns the n entries with the highest counts, highest first, ties in
// key order by cmp.
func (t *topK[K, V]) Top(n int, cmp func(a, b K) int) []topEntry[K, V] {
	out := slices.Clone(t.heap)
	slices.SortFunc(out, func(a, b topEntry[K, V]) int {
		if a.count != b.count {
			return b.count - a.count
		}
		return cmp(a.key, b.key)
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (t *topK[K, V]) less(i, j int) bool { return t.heap[i].count < t.heap[j].count }

func (t *topK[K, V]) swap(i, j int) {
	t.heap[i], t.heap[j] = t.heap[j], t.heap[i]
	t.idx[t.heap[i].key] = i
	t.idx[t.heap[j].key] = j
}

func (t *topK[K, V]) up(i int) {
	for i > 0 {
		p := (i - 1) / 2
		if !t.less(i, p) {
			return
		}
		t.swap(i, p)
		i = p
	}
}

func (t *topK[K, V]) down(i int) {
	n := len(t.heap)
	for {
		l := 2*i + 1
		if l >= n {
			return
		}
		m := l
		if r := l + 1; r < n && t.less(r, l) {
			m = r
		}
		if !t.less(m, i) {
			return
		}
		t.swap(i, m)
		i = m
	}
}
