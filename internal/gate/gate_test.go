package gate

import (
	"context"
	"fmt"
	"testing"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
)

var ctx = context.Background()

func acct(host string, ageDays int, now time.Time) identity.Identity {
	return identity.Identity{Host: host, CreatedAt: now.AddDate(0, 0, -ageDays)}
}

func TestPolicy(t *testing.T) {
	g := New(Config{Deny: []string{"bad.example", "*.spam.example"}})
	for h, ok := range map[string]bool{"bad.example": false, "x.spam.example": false, "spam.example": true, "good.example": true} {
		if (g.HostAllowed(h) == nil) != ok {
			t.Errorf("open %s: want %v", h, ok)
		}
	}
	g = New(Config{Allowlist: true, Allow: []string{"mi.okin-jp.net", "*.casa"}, Deny: []string{"evil.casa"}})
	for h, ok := range map[string]bool{"mi.okin-jp.net": true, "a.casa": true, "evil.casa": false, "other.example": false} {
		if (g.HostAllowed(h) == nil) != ok {
			t.Errorf("allowlist %s: want %v", h, ok)
		}
	}
}

func TestBotAndAge(t *testing.T) {
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	g := New(Config{RejectBots: true, MinAgeDays: 7}).WithClock(func() time.Time { return now })
	bot := acct("h", 100, now)
	bot.Bot = true
	if g.Check(ctx, bot, "s1", true) == nil {
		t.Error("bot accepted")
	}
	if g.Check(ctx, acct("h", 6, now), "s2", true) == nil {
		t.Error("young account accepted")
	}
	if err := g.Check(ctx, acct("h", 7, now), "s3", true); err != nil {
		t.Error(err)
	}
	// Existing people are not gated again (DB modes).
	if err := g.Check(ctx, bot, "s1", false); err != nil {
		t.Error(err)
	}
	if err := New(Config{}).Check(ctx, bot, "s1", true); err != nil {
		t.Error("gates off but refused:", err)
	}
}

func TestRates(t *testing.T) {
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	g := New(Config{PerHostPerDay: 3, GlobalPerHour: 5}).WithClock(func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if err := g.Check(ctx, acct("a", 30, now), fmt.Sprint("a", i), true); err != nil {
			t.Fatal(err)
		}
	}
	if g.Check(ctx, acct("a", 30, now), "a3", true) == nil {
		t.Error("4th from one host accepted")
	}
	if err := g.Check(ctx, acct("a", 30, now), "a1", true); err != nil {
		t.Error("same person again refused:", err)
	}
	for i := 0; i < 2; i++ {
		if err := g.Check(ctx, acct("b", 30, now), fmt.Sprint("b", i), true); err != nil {
			t.Fatal(err)
		}
	}
	if g.Check(ctx, acct("c", 30, now), "c0", true) == nil {
		t.Error("6th in the hour accepted")
	}
	now = now.Add(time.Hour)
	if err := g.Check(ctx, acct("c", 30, now), "c0", true); err != nil {
		t.Error("global window did not roll:", err)
	}
	if g.Check(ctx, acct("a", 30, now), "a9", true) == nil {
		t.Error("host window rolled too early")
	}
	now = now.Add(23 * time.Hour)
	if err := g.Check(ctx, acct("a", 30, now), "a9", true); err != nil {
		t.Error("host window did not roll:", err)
	}
}
