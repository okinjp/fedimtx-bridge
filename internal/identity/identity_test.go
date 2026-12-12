package identity

import "testing"

func TestSubStable(t *testing.T) {
	k := []byte("0123456789abcdef0123456789abcdef")
	a := Sub(k, "mi.okin-jp.net", "9abc")
	if a != Sub(k, "mi.okin-jp.net", "9abc") || len(a) != 43 {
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
		{DefaultLocalpart, "okin_p", "mi.okin-jp.net", "okin_p=mi.okin-jp.net"},
		{DefaultLocalpart, "Okin", "Example.COM", "okin=example.com"},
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
		{":blobcat: おき :ablob_wave@misskey.io:", "okin"}: "おき",
		{"  ", "okin"}:         "okin",
		{":only:", "okin"}:     "okin",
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
	id := Identity{Software: "misskey", Host: "mi.okin-jp.net", ID: "9", Username: "okin", Name: "おき", Birthdate: "1999-03-19"}
	c := id.Claims("S", "okin=mi.okin-jp.net", []string{"openid"}, Options{})
	if len(c) != 1 || c["sub"] != "S" {
		t.Fatalf("openid only: %v", c)
	}
	c = id.Claims("S", "okin=mi.okin-jp.net", []string{"openid", "profile"}, Options{})
	if c["username"] != "okin=mi.okin-jp.net" || c["preferred_username"] != "okin@mi.okin-jp.net" || c["name"] != "おき" {
		t.Fatalf("profile: %v", c)
	}
	if _, ok := c["birthdate"]; ok {
		t.Error("birthdate must be off by default")
	}
	if _, ok := c["acct"]; ok {
		t.Error("fediverse claims without scope")
	}
	c = id.Claims("S", "l", []string{"openid", "profile", "fediverse", "email"}, Options{Birthdate: true})
	if c["birthdate"] != "1999-03-19" || c["acct"] != "okin@mi.okin-jp.net" || c["bot"] != false {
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
