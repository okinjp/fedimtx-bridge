package identity

import "testing"

func TestSubStable(t *testing.T) {
	k := []byte("0123456789abcdef0123456789abcdef")
	a := Sub(k, "mi.example.org", "9abc")
	if a != Sub(k, "mi.example.org", "9abc") || len(a) != 43 {
		t.Fatal(a)
	}
	// The separator keeps (host, id) pairs apart.
	if Sub(k, "a.b", "c") == Sub(k, "a.bc", "") {
		t.Fatal("collision")
	}
	if Sub(k, "x", "1") == Sub([]byte("other key other key other key 32"), "x", "1") {
		t.Fatal("key ignored")
	}
}

func TestLocalpart(t *testing.T) {
	cases := []struct{ tmpl, user, host, want string }{
		{DefaultLocalpart, "alice", "mi.example.org", "alice=mi.example.org"},
		{DefaultLocalpart, "Alice", "Example.COM", "alice=example.com"},
		{"{user}", "a b!", "h", "a_b_"},
		{"m.{user}", "x", "h", "m.x"},
	}
	for _, c := range cases {
		if got := Localpart(c.tmpl, c.user, c.host); got != c.want {
			t.Errorf("Localpart(%q,%q,%q) = %q, want %q", c.tmpl, c.user, c.host, got, c.want)
		}
	}
}

func TestDisplayName(t *testing.T) {
	cases := map[[2]string]string{
		{":blobcat: アリス :ablob_wave@misskey.io:", "alice"}: "アリス",
		{"  ", "alice"}:         "alice",
		{":only:", "alice"}:     "alice",
		{"a  b", "x"}:          "a b",
		{"time 12:30:45", "x"}: "time 12:30:45",
	}
	for in, want := range cases {
		if got := DisplayName(in[0], in[1]); got != want {
			t.Errorf("DisplayName(%q) = %q, want %q", in[0], got, want)
		}
	}
}

func TestClaims(t *testing.T) {
	id := Identity{Software: "misskey", Host: "mi.example.org", ID: "9", Username: "alice", Name: "アリス", Birthdate: "1999-03-19"}
	c := id.Claims("S", "alice=mi.example.org", []string{"openid"}, Options{})
	if len(c) != 1 || c["sub"] != "S" {
		t.Fatalf("openid only: %v", c)
	}
	c = id.Claims("S", "alice=mi.example.org", []string{"openid", "profile"}, Options{})
	if c["username"] != "alice=mi.example.org" || c["preferred_username"] != "alice@mi.example.org" || c["name"] != "アリス" {
		t.Fatalf("profile: %v", c)
	}
	if _, ok := c["birthdate"]; ok {
		t.Error("birthdate must be off by default")
	}
	if _, ok := c["acct"]; ok {
		t.Error("fediverse claims without scope")
	}
	c = id.Claims("S", "l", []string{"openid", "profile", "fediverse", "email"}, Options{Birthdate: true})
	if c["birthdate"] != "1999-03-19" || c["acct"] != "alice@mi.example.org" || c["bot"] != false {
		t.Fatalf("all: %v", c)
	}
	if _, ok := c["email"]; ok {
		t.Error("email must never appear")
	}
}

// The unlink-cooldown hash (spec 6) is stable for one account, differs
// between accounts, and never equals the sub the same account would
// produce, so a tombstone cannot be read as a sub.
func TestUnlinkedHash(t *testing.T) {
	key := []byte("sub-key-sub-key-sub-key-sub-key!")
	h := UnlinkedHash(key, "mi.example", "1")
	if h != UnlinkedHash(key, "mi.example", "1") {
		t.Error("hash not stable")
	}
	if h == UnlinkedHash(key, "mi.example", "2") || h == UnlinkedHash(key, "m.example", "1") {
		t.Error("hash collides between accounts")
	}
	if h == Sub(key, "mi.example", "1") {
		t.Error("hash equals sub for the same account")
	}
	if h == UnlinkedHash([]byte("other-key-other-key-other-key!!"), "mi.example", "1") {
		t.Error("hash does not depend on the key")
	}
}
