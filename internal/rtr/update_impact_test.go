package rtr

import (
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/rtrtest"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// updateClient is a test client whose deltas, with their store.Update,
// arrive on a channel. Clients made with the same stores share them, as
// raven serve's do.
type updateClient struct {
	*testClient
	deltas chan *store.Delta
}

func newUpdateClient(t *testing.T, cache *rtrtest.Cache, vrps *store.VRPStore, aspas *store.ASPAStore) *updateClient {
	t.Helper()
	c, err := NewClient(cache.Addr(), "tcp", nil, vrps, aspas, 2, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	c.unit = time.Millisecond
	c.retryMin, c.retryMax = 10*time.Millisecond, 50*time.Millisecond
	uc := &updateClient{testClient: &testClient{Client: c, syncs: make(chan struct{}, 64)}, deltas: make(chan *store.Delta, 16)}
	c.SetOnUpdate(func(d *store.Delta) { uc.deltas <- d })
	c.SetOnSync(func() { uc.syncs <- struct{}{} })
	return uc
}

func (uc *updateClient) next(t *testing.T, what string) *store.Update {
	t.Helper()
	select {
	case d := <-uc.deltas:
		if d.Update == nil {
			t.Fatalf("%s: delta without an Update", what)
		}
		return d.Update
	case <-time.After(5 * time.Second):
		t.Fatalf("no update for %s", what)
		return nil
	}
}

func serialQueryOn(t *testing.T, cache *rtrtest.Cache, conn *rtrtest.Conn, session uint16, serial uint32) {
	t.Helper()
	conn.Send(rtrtest.SerialNotify(2, session, serial))
	if q := cache.Next(5 * time.Second); q.Type != rtrtest.PDUSerialQuery {
		t.Fatalf("query type %d after Serial Notify, want a Serial Query", q.Type)
	}
}

// Each update says which update it was (cache, sessions, serials, sync type
// and why) and what it changed in the cache's own records, with the data's
// totals and fingerprint before and after.
func TestUpdateDescribesSync(t *testing.T) {
	cache := rtrtest.NewCache(t)
	uc := newUpdateClient(t, cache, store.NewVRPStore(), store.NewASPAStore())
	uc.start(t)

	conn, _ := fullSync(t, cache, 2, 1, 600, 600, 7200)
	u := uc.next(t, "the first sync")
	if u.Cause != store.UpdateCauseRTR || u.SyncType != "full" || u.FullSyncReason != store.FullSyncFirst ||
		u.PreviousSessionID != nil || u.SerialFrom != nil || u.SerialTo != 1 || u.SessionID != 7 ||
		u.SessionChanged() || u.FingerprintFrom != "" || u.FingerprintTo == "" ||
		u.Changes.VRPAdded != 1 || u.VRPTotalBefore != 0 || u.VRPTotalAfter != 1 {
		t.Fatalf("first sync's update = %+v", u)
	}
	if want := cache.Addr() + "/7/1"; u.ID() != want {
		t.Errorf("update_id = %q, want %q", u.ID(), want)
	}
	firstFP := u.FingerprintTo

	added := netip.MustParsePrefix("198.51.100.0/24")
	serialQueryOn(t, cache, conn, 7, 2)
	conn.Send(rtrtest.CacheResponse(2, 7),
		rtrtest.IPv4Prefix(2, true, added, 24, 65001),
		rtrtest.IPv4Prefix(2, false, testPrefix, 24, 65000),
		rtrtest.ASPA(true, 64500, 64502, 64501),
		rtrtest.EndOfData(2, 7, 2, 600, 600, 7200))
	u = uc.next(t, "the incremental sync")
	ch := u.Changes
	if u.SyncType != "incremental" || u.FullSyncReason != "" || *u.SerialFrom != 1 || u.SerialTo != 2 ||
		*u.PreviousSessionID != 7 || u.FingerprintFrom != firstFP || u.FingerprintTo == firstFP ||
		u.VRPTotalBefore != 1 || u.VRPTotalAfter != 1 || u.ASPATotalBefore != 0 || u.ASPATotalAfter != 1 {
		t.Fatalf("incremental update = %+v", u)
	}
	if ch.VRPAdded != 1 || ch.VRPRemoved != 1 ||
		!slices.Equal(ch.VRPAddedItems, []types.VRP{{Prefix: added, MaxLength: 24, ASN: 65001}}) ||
		!slices.Equal(ch.VRPRemovedItems, []types.VRP{{Prefix: testPrefix, MaxLength: 24, ASN: 65000}}) ||
		ch.VRPRemovedHeld+ch.VRPAddedHeld+ch.ASPAMasked != 0 {
		t.Fatalf("incremental VRP changes = %+v", ch)
	}
	if ch.ASPAAdded != 1 || len(ch.ASPAItems) != 1 || ch.ASPAItems[0].Change != store.ASPAChangeAdded ||
		!slices.Equal(ch.ASPAItems[0].ProvidersAdded, []uint32{64501, 64502}) || ch.ASPAItems[0].ProvidersAfterCount != 2 {
		t.Fatalf("incremental ASPA changes = %+v", ch)
	}

	// A replacement with fewer providers is a change, as a provider diff.
	serialQueryOn(t, cache, conn, 7, 3)
	conn.Send(rtrtest.CacheResponse(2, 7), rtrtest.ASPA(true, 64500, 64501), rtrtest.EndOfData(2, 7, 3, 600, 600, 7200))
	u = uc.next(t, "the ASPA replacement")
	if a := u.Changes.ASPAItems; u.Changes.ASPAChanged != 1 || len(a) != 1 || a[0].Change != store.ASPAChangeChanged ||
		len(a[0].ProvidersAdded) != 0 || !slices.Equal(a[0].ProvidersRemoved, []uint32{64502}) ||
		a[0].ProvidersBeforeCount != 2 || a[0].ProvidersAfterCount != 1 {
		t.Fatalf("ASPA replacement = %+v", u.Changes)
	}

	// Cache Reset: a full sync, against the data before it.
	serialQueryOn(t, cache, conn, 7, 4)
	conn.Send(rtrtest.CacheReset(2))
	if q := cache.Next(5 * time.Second); q.Type != rtrtest.PDUResetQuery {
		t.Fatalf("query type %d after Cache Reset, want a Reset Query", q.Type)
	}
	conn.Send(rtrtest.CacheResponse(2, 7), rtrtest.IPv4Prefix(2, true, added, 24, 65001),
		rtrtest.EndOfData(2, 7, 4, 600, 600, 7200))
	u = uc.next(t, "the Cache Reset sync")
	if u.SyncType != "full" || u.FullSyncReason != store.FullSyncCacheReset || u.SessionChanged() ||
		u.Changes.VRPAdded != 0 || u.Changes.VRPRemoved != 0 || u.Changes.ASPARemoved != 1 ||
		u.ASPATotalBefore != 1 || u.ASPATotalAfter != 0 {
		t.Fatalf("Cache Reset update = %+v", u)
	}

	// The cache restarts with a new session: a reconnect, reported against
	// the old session's data.
	conn.Close()
	q := cache.Next(5 * time.Second)
	if q.Type != rtrtest.PDUResetQuery {
		t.Fatalf("query type %d after reconnecting, want a Reset Query", q.Type)
	}
	q.Conn.Send(rtrtest.CacheResponse(2, 9), rtrtest.IPv4Prefix(2, true, added, 24, 65001),
		rtrtest.EndOfData(2, 9, 0, 600, 600, 7200))
	u = uc.next(t, "the reconnect")
	if u.FullSyncReason != store.FullSyncReconnect || !u.SessionChanged() || *u.PreviousSessionID != 7 ||
		*u.SerialFrom != 4 || u.SerialTo != 0 || u.FingerprintFrom != u.FingerprintTo ||
		!u.Changes.Empty() {
		t.Fatalf("reconnect update = %+v", u)
	}
	if want := cache.Addr() + "/9/0"; u.ID() != want {
		t.Errorf("update_id after the reconnect = %q, want %q", u.ID(), want)
	}
}

// A change at one cache that another cache's data covers leaves the union as
// it was: masked, with the other cache as holder. Once the other cache
// changes too, the change is not masked.
func TestUpdateMaskedChanges(t *testing.T) {
	vrps, aspas := store.NewVRPStore(), store.NewASPAStore()
	cacheA, cacheB := rtrtest.NewCache(t), rtrtest.NewCache(t)
	a := newUpdateClient(t, cacheA, vrps, aspas)
	b := newUpdateClient(t, cacheB, vrps, aspas)
	a.start(t)
	b.start(t)
	other := netip.MustParsePrefix("203.0.113.0/24")
	sync := func(cache *rtrtest.Cache, uc *updateClient) *rtrtest.Conn {
		q := cache.Next(5 * time.Second)
		q.Conn.Send(rtrtest.CacheResponse(2, 7), rtrtest.IPv4Prefix(2, true, testPrefix, 24, 65000),
			rtrtest.IPv4Prefix(2, true, other, 24, 65002), rtrtest.ASPA(true, 64500, 64501),
			rtrtest.EndOfData(2, 7, 1, 600, 600, 7200))
		uc.next(t, "a first sync")
		return q.Conn
	}
	connA, connB := sync(cacheA, a), sync(cacheB, b)
	bBit := uint64(1) << b.Owner()

	serialQueryOn(t, cacheA, connA, 7, 2)
	connA.Send(rtrtest.CacheResponse(2, 7), rtrtest.IPv4Prefix(2, false, testPrefix, 24, 65000),
		rtrtest.ASPA(false, 64500), rtrtest.EndOfData(2, 7, 2, 600, 600, 7200))
	u := a.next(t, "A's withdrawals")
	ch := u.Changes
	if ch.VRPRemoved != 1 || ch.VRPRemovedHeld != 1 || ch.ASPARemoved != 1 || ch.ASPAMasked != 1 || len(ch.MaskedItems) != 2 {
		t.Fatalf("A's withdrawals: %+v, want the VRP and the ASPA record masked", ch)
	}
	for _, m := range ch.MaskedItems {
		if m.Holders != bBit {
			t.Errorf("masked %+v: holders %b, want B's owner bit %b", m, m.Holders, bBit)
		}
	}

	serialQueryOn(t, cacheB, connB, 7, 2)
	connB.Send(rtrtest.CacheResponse(2, 7), rtrtest.IPv4Prefix(2, false, testPrefix, 24, 65000),
		rtrtest.EndOfData(2, 7, 2, 600, 600, 7200))
	if u := b.next(t, "B's withdrawal"); u.Changes.VRPRemoved != 1 || u.Changes.VRPRemovedHeld != 0 || len(u.Changes.MaskedItems) != 0 {
		t.Fatalf("B's withdrawal, with no other holder: %+v, want unmasked", u.Changes)
	}

	// A full sync's removals are masked the same way: A resyncs without
	// the VRP B still holds.
	serialQueryOn(t, cacheA, connA, 7, 3)
	connA.Send(rtrtest.CacheReset(2))
	if q := cacheA.Next(5 * time.Second); q.Type != rtrtest.PDUResetQuery {
		t.Fatalf("query type %d after Cache Reset, want a Reset Query", q.Type)
	}
	connA.Send(rtrtest.CacheResponse(2, 7), rtrtest.EndOfData(2, 7, 3, 600, 600, 7200))
	u = a.next(t, "A's empty resync")
	if ch := u.Changes; ch.VRPRemoved != 1 || ch.VRPRemovedHeld != 1 || len(ch.MaskedItems) != 1 ||
		ch.MaskedItems[0].VRP.Prefix != other || ch.MaskedItems[0].Holders != bBit {
		t.Fatalf("A's resync without %s: %+v, want it removed and masked by B", other, ch)
	}
}
