package resolve

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gitlab.com/okin-jp-group/fediprobe"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/budget"
)

// guardEnv is a Resolver over a store that already knows mi.example
// (fresh probe record, NodeInfo not due), with a counting WebFinger
// lookup and a manual clock.
type guardEnv struct {
	r      *Resolver
	store  *fediprobe.MemoryStore
	now    time.Time
	lookup atomic.Int32
	answer func(user, host string) (string, error)
}

func newGuardEnv(t *testing.T) *guardEnv {
	t.Helper()
	e := &guardEnv{store: &fediprobe.MemoryStore{}, now: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
	e.answer = func(_, host string) (string, error) { return host, nil }
	rec := fediprobe.Record{Server: fediprobe.Server{
		Host: "mi.example", Status: fediprobe.StatusOK, API: fediprobe.APIMisskey,
		SignIn: []string{fediprobe.AuthMiAuth}, CheckedAt: e.now,
	}}
	rec.NodeInfo.WellKnown.ExpiresAt = e.now.Add(24 * time.Hour)
	if err := e.store.Put(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	probe := fediprobe.NewResolver(fediprobe.New(0, "t"), e.store)
	probe.Now = func() time.Time { return e.now }
	e.r = &Resolver{
		Probe: probe,
		Now:   func() time.Time { return e.now },
		Lookup: func(_ context.Context, user, host string) (string, error) {
			e.lookup.Add(1)
			return e.answer(user, host)
		},
	}
	return e
}

func (e *guardEnv) resolve(t *testing.T, input string) error {
	t.Helper()
	_, err := e.r.Resolve(context.Background(), input)
	return err
}

// A cached host and a cached WebFinger answer take no budget slot: with
// the budget completely full, the normal login still goes through and
// no upstream call is made.
func TestCachedLoginTakesNoBudget(t *testing.T) {
	e := newGuardEnv(t)
	e.r.Budget = budget.New(1, 1)
	if err := e.resolve(t, "@okin@mi.example"); err != nil {
		t.Fatal(err)
	}
	if n := e.lookup.Load(); n != 1 {
		t.Fatalf("webfinger calls = %d, want 1", n)
	}
	release, err := e.r.Budget.Acquire("mi.example")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	// Precondition: the budget is full, for this host and overall.
	if _, err := e.r.Budget.Acquire("mi.example"); !errors.Is(err, budget.ErrBusy) {
		t.Fatalf("precondition: budget not full: %v", err)
	}
	if err := e.resolve(t, "@okin@mi.example"); err != nil {
		t.Fatalf("cached acct login refused: %v", err)
	}
	if err := e.resolve(t, "mi.example"); err != nil {
		t.Fatalf("cached host login refused: %v", err)
	}
	if n := e.lookup.Load(); n != 1 {
		t.Fatalf("webfinger calls after cache hits = %d, want 1", n)
	}
}

// Concurrent lookups of one acct share one upstream call.
func TestWebFingerSingleflight(t *testing.T) {
	e := newGuardEnv(t)
	entered := make(chan struct{})
	unblock := make(chan struct{})
	var once sync.Once
	e.answer = func(_, host string) (string, error) {
		once.Do(func() { close(entered) })
		<-unblock
		return host, nil
	}
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Case differs: acct matching folds case, so is one flight.
			user := "okin"
			if i%2 == 1 {
				user = "Okin"
			}
			_, errs[i] = e.r.LookupAccountHost(context.Background(), user, "mi.example")
		}()
	}
	<-entered
	// Precondition: the leader is inside the upstream lookup.
	time.Sleep(50 * time.Millisecond)
	if got := e.lookup.Load(); got != 1 {
		t.Fatalf("upstream lookups while flight in progress = %d, want 1", got)
	}
	close(unblock)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("waiter %d: %v", i, err)
		}
	}
	if got := e.lookup.Load(); got != 1 {
		t.Fatalf("upstream lookups = %d, want 1", got)
	}
}

func TestWebFingerCachePolicy(t *testing.T) {
	t.Run("unknown is cached", func(t *testing.T) {
		e := newGuardEnv(t)
		e.answer = func(_, _ string) (string, error) {
			return "", fmt.Errorf("%w: status 404", fediprobe.ErrAccountHostUnknown)
		}
		for range 2 {
			if err := e.resolve(t, "@okin@mi.example"); err != nil {
				t.Fatal(err)
			}
		}
		if n := e.lookup.Load(); n != 1 {
			t.Fatalf("lookups = %d, want 1 (negative answer cached)", n)
		}
	})
	t.Run("temporary is not cached", func(t *testing.T) {
		e := newGuardEnv(t)
		e.answer = func(_, _ string) (string, error) {
			return "", fmt.Errorf("%w: status 503", fediprobe.ErrAccountHostTemporary)
		}
		for range 2 {
			if err := e.resolve(t, "@okin@mi.example"); err != nil {
				t.Fatal(err)
			}
		}
		if n := e.lookup.Load(); n != 2 {
			t.Fatalf("lookups = %d, want 2 (temporary failure retried)", n)
		}
	})
	t.Run("expires after the TTL", func(t *testing.T) {
		e := newGuardEnv(t)
		if err := e.resolve(t, "@okin@mi.example"); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(DefaultWebFingerTTL + time.Second)
		if err := e.resolve(t, "@okin@mi.example"); err != nil {
			t.Fatal(err)
		}
		if n := e.lookup.Load(); n != 2 {
			t.Fatalf("lookups = %d, want 2 after TTL", n)
		}
	})
}

// A cold host needs a probe, so it needs a slot: with the budget full
// it is refused at once and nothing is probed or looked up.
func TestColdHostRefusedWhenBudgetFull(t *testing.T) {
	e := newGuardEnv(t)
	e.r.Budget = budget.New(1, 1)
	release, err := e.r.Budget.Acquire("other.example")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := e.resolve(t, "cold.example"); !errors.Is(err, budget.ErrBusy) {
		t.Fatalf("cold host: %v", err)
	}
	if rec, _ := e.store.Get(context.Background(), "cold.example"); rec != nil {
		t.Fatalf("probe ran despite refusal: %+v", rec)
	}
	if err := e.resolve(t, "@okin@cold.example"); !errors.Is(err, budget.ErrBusy) {
		t.Fatalf("cold acct: %v", err)
	}
	if n := e.lookup.Load(); n != 0 {
		t.Fatalf("webfinger calls = %d, want 0", n)
	}
}

// The per-host limit applies to WebFinger lookups too, without
// refusing other hosts.
func TestWebFingerPerHostBudget(t *testing.T) {
	e := newGuardEnv(t)
	e.r.Budget = budget.New(0, 1)
	release, err := e.r.Budget.Acquire("mi.example")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := e.r.LookupAccountHost(context.Background(), "someone", "mi.example"); !errors.Is(err, budget.ErrBusy) {
		t.Fatalf("same host over budget: %v", err)
	}
	if n := e.lookup.Load(); n != 0 {
		t.Fatalf("lookups = %d, want 0", n)
	}
	if _, err := e.r.LookupAccountHost(context.Background(), "someone", "else.example"); err != nil {
		t.Fatalf("other host refused: %v", err)
	}
}

type countingStore struct {
	*fediprobe.MemoryStore
	puts atomic.Int32
}

func (s *countingStore) Put(ctx context.Context, rec fediprobe.Record) error {
	s.puts.Add(1)
	return s.MemoryStore.Put(ctx, rec)
}

// Invalidation is accepted at most once per interval per host, so a
// repeatedly failing login cannot force a full re-probe every time.
func TestInvalidateRateLimited(t *testing.T) {
	e := newGuardEnv(t)
	store := &countingStore{MemoryStore: e.store}
	e.r.Probe.Store = store
	ctx := context.Background()

	e.r.Invalidate(ctx, "mi.example", "start: boom")
	if n := store.puts.Load(); n != 1 {
		t.Fatalf("first invalidate puts = %d, want 1", n)
	}
	rec, _ := e.store.Get(ctx, "mi.example")
	if rec.Invalidated == "" {
		t.Fatal("precondition: record was not invalidated")
	}
	e.r.Invalidate(ctx, "mi.example", "start: boom again")
	e.r.Invalidate(ctx, "MI.example", "start: boom again")
	if n := store.puts.Load(); n != 1 {
		t.Fatalf("invalidate inside the interval puts = %d, want 1", n)
	}
	e.now = e.now.Add(DefaultInvalidateInterval + time.Second)
	e.r.Invalidate(ctx, "mi.example", "start: later")
	if n := store.puts.Load(); n != 2 {
		t.Fatalf("invalidate after the interval puts = %d, want 2", n)
	}
}

// Concurrent resolves of one cold host share one probe, and only the
// leader holds a budget slot while it runs.
func TestProbeSingleflight(t *testing.T) {
	e := newGuardEnv(t)
	e.r.Budget = budget.New(1, 1)
	entered := make(chan struct{})
	unblock := make(chan struct{})
	var once sync.Once
	var probes atomic.Int32
	e.r.probeCall = func(_ context.Context, server string) (fediprobe.Server, error) {
		probes.Add(1)
		once.Do(func() { close(entered) })
		<-unblock
		return fediprobe.Server{
			Host: server, Status: fediprobe.StatusOK, API: fediprobe.APIMisskey,
			SignIn: []string{fediprobe.AuthMiAuth}, CheckedAt: e.now,
		}, nil
	}
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = e.resolve(t, "cold.example")
		}()
	}
	<-entered
	time.Sleep(50 * time.Millisecond)
	// Precondition: one probe is running and holds the only slot.
	if got := probes.Load(); got != 1 {
		t.Fatalf("probes in flight = %d, want 1", got)
	}
	if g, h := e.r.Budget.InUse("cold.example"); g != 1 || h != 1 {
		t.Fatalf("slots held = %d/%d, want 1/1 (leader only)", g, h)
	}
	close(unblock)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("waiter %d: %v", i, err)
		}
	}
	if got := probes.Load(); got != 1 {
		t.Fatalf("probes = %d, want 1", got)
	}
	if g, _ := e.r.Budget.InUse("cold.example"); g != 0 {
		t.Fatalf("slots after probe = %d", g)
	}
}
