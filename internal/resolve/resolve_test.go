package resolve

import (
	"testing"

	"gitlab.com/okin-jp-group/fediprobe"
)

func TestPick(t *testing.T) {
	o := &fediprobe.OAuthServer{AuthorizationEndpoint: "https://h/oauth/authorize", TokenEndpoint: "https://h/oauth/token", PKCES256: true}
	cases := []struct {
		name string
		s    fediprobe.Server
		want string
	}{
		{"miauth first", fediprobe.Server{Host: "h", SignIn: []string{"misskey-oauth2", "miauth"}, OAuth: o}, "miauth"},
		{"misskey oauth2", fediprobe.Server{Host: "h", SignIn: []string{"misskey-oauth2"}, OAuth: o}, "misskey-oauth2"},
		{"no pkce", fediprobe.Server{Host: "h", SignIn: []string{"misskey-oauth2"}, OAuth: &fediprobe.OAuthServer{AuthorizationEndpoint: "a", TokenEndpoint: "b"}}, ""},
		{"mastodon", fediprobe.Server{Host: "h", SignIn: []string{"mastodon-oauth"}, OAuth: o}, "mastodon"},
		{"secondary loses to miauth", fediprobe.Server{Host: "h", SignIn: []string{"miauth"},
			Secondary: &fediprobe.Secondary{API: "mastodon", SignIn: []string{"mastodon-oauth"}, OAuth: o}}, "miauth"},
		{"secondary used", fediprobe.Server{Host: "h", Secondary: &fediprobe.Secondary{API: "mastodon", SignIn: []string{"mastodon-oauth"}, OAuth: o}}, "mastodon"},
		{"indieauth only", fediprobe.Server{Host: "h", SignIn: []string{"indieauth"}, OAuth: o}, ""},
	}
	for _, c := range cases {
		tg, ok := pick(c.s)
		if (c.want == "") == ok || ok && tg.Method != c.want {
			t.Errorf("%s: got %v %v", c.name, tg.Method, ok)
		}
		if ok && tg.Method != "miauth" && tg.TokenURL == "" {
			t.Errorf("%s: endpoints missing", c.name)
		}
	}
}
