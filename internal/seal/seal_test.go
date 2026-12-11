package seal

import (
	"testing"
	"time"
)

func TestSeal(t *testing.T) {
	key := make([]byte, 32)
	s, _ := New(key)
	now := time.Unix(1_800_000_000, 0)
	s = s.WithClock(func() time.Time { return now })
	tok, err := s.Seal("code", map[string]string{"a": "b"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := s.Open("code", tok, &got); err != nil || got["a"] != "b" {
		t.Fatalf("open: %v %v", err, got)
	}
	if s.Open("flow", tok, &got) == nil {
		t.Error("opened under another purpose")
	}
	other, _ := New(append([]byte{1}, key[1:]...))
	if other.Open("code", tok, &got) == nil {
		t.Error("opened with another key")
	}
	if s.Open("code", tok[:len(tok)-2]+"AA", &got) == nil {
		t.Error("tampered token opened")
	}
	late := s.WithClock(func() time.Time { return now.Add(time.Minute) })
	if late.Open("code", tok, &got) == nil {
		t.Error("expired token opened")
	}
	if _, err := New(key[:16]); err == nil {
		t.Error("short key accepted")
	}
}
