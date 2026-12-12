package budget

import (
	"errors"
	"testing"
	"time"
)

// acquireNow fails the test if Acquire does not return promptly: over
// budget must be an immediate refusal, never a queue.
func acquireNow(t *testing.T, l *Limiter, host string) (func(), error) {
	t.Helper()
	type res struct {
		release func()
		err     error
	}
	ch := make(chan res, 1)
	go func() {
		r, err := l.Acquire(host)
		ch <- res{r, err}
	}()
	select {
	case r := <-ch:
		return r.release, r.err
	case <-time.After(2 * time.Second):
		t.Fatalf("Acquire(%q) queued instead of refusing at once", host)
		return nil, nil
	}
}

func TestGlobalLimitRefusesAtOnce(t *testing.T) {
	l := New(2, 0)
	r1, err := acquireNow(t, l, "a.example")
	if err != nil {
		t.Fatal(err)
	}
	r2, err := acquireNow(t, l, "b.example")
	if err != nil {
		t.Fatal(err)
	}
	// Precondition: the global budget is now full.
	if g, _ := l.InUse("a.example"); g != 2 {
		t.Fatalf("in use = %d, want 2", g)
	}
	if _, err := acquireNow(t, l, "c.example"); !errors.Is(err, ErrBusy) {
		t.Fatalf("over global budget: %v", err)
	}
	r1()
	r3, err := acquireNow(t, l, "c.example")
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	r2()
	r3()
	if g, _ := l.InUse("c.example"); g != 0 {
		t.Fatalf("in use after releases = %d", g)
	}
}

func TestPerHostLimitRefusesAtOnce(t *testing.T) {
	l := New(0, 2)
	r1, _ := acquireNow(t, l, "a.example")
	r2, _ := acquireNow(t, l, "A.Example.") // same host, folded
	// Precondition: a.example holds both of its slots, global is open.
	if _, h := l.InUse("a.example"); h != 2 {
		t.Fatalf("host in use = %d, want 2", h)
	}
	if _, err := acquireNow(t, l, "a.example"); !errors.Is(err, ErrBusy) {
		t.Fatalf("over per-host budget: %v", err)
	}
	// Another host is unaffected.
	r3, err := acquireNow(t, l, "b.example")
	if err != nil {
		t.Fatalf("other host refused: %v", err)
	}
	r1()
	r2()
	r3()
}

func TestReleaseIsIdempotentAndNilIsUnlimited(t *testing.T) {
	l := New(1, 1)
	r, err := l.Acquire("a.example")
	if err != nil {
		t.Fatal(err)
	}
	r()
	r() // must not free a second slot
	if g, h := l.InUse("a.example"); g != 0 || h != 0 {
		t.Fatalf("in use = %d/%d", g, h)
	}
	r2, err := l.Acquire("a.example")
	if err != nil {
		t.Fatal(err)
	}
	defer r2()
	if _, err := acquireNow(t, l, "a.example"); !errors.Is(err, ErrBusy) {
		t.Fatalf("double release freed an extra slot: %v", err)
	}

	var nilLimiter *Limiter
	for i := 0; i < 100; i++ {
		rel, err := nilLimiter.Acquire("a.example")
		if err != nil {
			t.Fatal(err)
		}
		rel()
	}
}
