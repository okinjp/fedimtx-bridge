package keys

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeKey(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func day(n int) time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, n) }

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	a, b, c := writeKey(t, dir, "a.pem"), writeKey(t, dir, "b.pem"), writeKey(t, dir, "c.pem")
	// Listed out of order on purpose.
	s, err := Load([]Source{{c, day(180)}, {a, day(0)}, {b, day(90)}})
	if err != nil {
		t.Fatal(err)
	}
	ids := func(ks []Key) (out []time.Time) {
		for _, k := range ks {
			out = append(out, k.Created)
		}
		return
	}
	cases := []struct {
		now       time.Time
		active    time.Time
		published []time.Time
		due       bool
	}{
		{day(10), day(0), []time.Time{day(0), day(90), day(180)}, false},
		{day(89), day(0), []time.Time{day(0), day(90), day(180)}, false},
		{day(100), day(90), []time.Time{day(0), day(90), day(180)}, false},
		{day(120), day(90), []time.Time{day(90), day(180)}, false},
		{day(200), day(180), []time.Time{day(90), day(180)}, false},
		{day(210), day(180), []time.Time{day(180)}, false},
		{day(270), day(180), []time.Time{day(180)}, true},
	}
	for _, tc := range cases {
		k, err := s.Active(tc.now)
		if err != nil || !k.Created.Equal(tc.active) {
			t.Errorf("%v: active %v, want %v (%v)", tc.now, k.Created, tc.active, err)
		}
		got := ids(s.Published(tc.now))
		if len(got) != len(tc.published) {
			t.Errorf("%v: published %v, want %v", tc.now, got, tc.published)
			continue
		}
		for i := range got {
			if !got[i].Equal(tc.published[i]) {
				t.Errorf("%v: published %v, want %v", tc.now, got, tc.published)
			}
		}
		if s.Due(tc.now) != tc.due {
			t.Errorf("%v: due %v, want %v", tc.now, !tc.due, tc.due)
		}
	}
	if _, err := s.Active(day(-1)); err == nil {
		t.Error("no key should be active before the first one")
	}
}

func TestDuplicateAndBad(t *testing.T) {
	dir := t.TempDir()
	a := writeKey(t, dir, "a.pem")
	if _, err := Load([]Source{{a, day(0)}, {a, day(1)}}); err == nil {
		t.Error("duplicate key accepted")
	}
	bad := filepath.Join(dir, "bad.pem")
	os.WriteFile(bad, []byte("nope"), 0o600)
	if _, err := Load([]Source{{bad, day(0)}}); err == nil {
		t.Error("bad PEM accepted")
	}
}

func TestJWKSHasNoPrivateParts(t *testing.T) {
	dir := t.TempDir()
	s, err := Load([]Source{{writeKey(t, dir, "a.pem"), day(0)}})
	if err != nil {
		t.Fatal(err)
	}
	set := s.JWKS(day(1))
	if len(set.Keys) != 1 || !set.Keys[0].IsPublic() || set.Keys[0].Algorithm != "RS256" || set.Keys[0].Use != "sig" {
		t.Fatalf("unexpected JWKS %+v", set.Keys)
	}
}
