package impact

import (
	"cmp"
	"testing"
)

// Until a key is evicted every count is exact and the counter says so; a
// heavy hitter survives any number of one-off keys, and the counter then
// reports itself approximate.
func TestTopK(t *testing.T) {
	tk := newTopK[int, []string](4)
	for i := range 3 {
		for range i + 1 {
			tk.Add(i, 1, func(v *[]string) { *v = append(*v, "x") })
		}
	}
	if tk.Approximate() {
		t.Fatal("approximate before any eviction")
	}
	top := tk.Top(2, cmp.Compare[int])
	if len(top) != 2 || top[0].key != 2 || top[0].count != 3 || len(top[0].val) != 3 || top[1].key != 1 {
		t.Fatalf("top = %+v", top)
	}
	for range 50 {
		tk.Add(100, 1, nil)
	}
	for i := 1000; i < 1100; i++ {
		tk.Add(i, 1, nil)
	}
	if !tk.Approximate() {
		t.Fatal("not approximate after evictions")
	}
	if top := tk.Top(1, cmp.Compare[int]); top[0].key != 100 || top[0].count < 50 {
		t.Fatalf("heavy hitter lost: %+v", top)
	}
	if tk.Len() != 4 {
		t.Errorf("tracks %d keys, want 4", tk.Len())
	}
	// Ties come in key order.
	tie := newTopK[int, struct{}](8)
	for _, k := range []int{5, 3, 9} {
		tie.Add(k, 1, nil)
	}
	if top := tie.Top(3, cmp.Compare[int]); top[0].key != 3 || top[1].key != 5 || top[2].key != 9 {
		t.Errorf("tie order %+v", top)
	}
}

// The heap stays a valid min-heap, and its index right, under increments of
// tracked keys and evictions.
func TestTopKHeapInvariant(t *testing.T) {
	tk := newTopK[int, struct{}](16)
	for i := range 2000 {
		tk.Add((i*7919)%37, 1+i%3, nil)
		for j := 1; j < len(tk.heap); j++ {
			if tk.heap[(j-1)/2].count > tk.heap[j].count {
				t.Fatalf("heap broken at step %d", i)
			}
		}
		for k, pos := range tk.idx {
			if tk.heap[pos].key != k {
				t.Fatalf("index broken at step %d", i)
			}
		}
	}
}
