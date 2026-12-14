package oidc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// fakeMatrixLinker proves one password and records associates.
type fakeMatrixLinker struct {
	password   string
	matrixID   string
	proofs     int
	associated []string
	assocErr   error
}

func (f *fakeMatrixLinker) VerifyPassword(_ context.Context, user, password string) (string, error) {
	f.proofs++
	if password != f.password {
		return "", errors.New("refused")
	}
	return f.matrixID, nil
}

func (f *fakeMatrixLinker) Associate(_ context.Context, providerID, userID, sub string) error {
	if f.assocErr != nil {
		return f.assocErr
	}
	f.associated = append(f.associated, providerID+" "+userID+" "+sub)
	return nil
}

func matrixEnv(t *testing.T) (*env, *fakeAuth, *fakeMatrixLinker) {
	t.Helper()
	e := newEnv(t)
	fa := &fakeAuth{}
	e.p.Auth, e.p.Accounts, e.p.Session = fa, fa, true
	e.p.MatrixServerName = "example.org"
	ml := &fakeMatrixLinker{password: "hunter2", matrixID: "@existing:example.org"}
	e.p.MatrixLink = ml
	e.up.id.Token = "upstream-token"
	return e, fa, ml
}

// The three choices stand in a column only when the Matrix link is
// configured; without it the page is the two choices there were.
func TestRegisterPageMatrixFormOnlyWhenConfigured(t *testing.T) {
	e, fa, _ := matrixEnv(t)
	body := toPrompt(t, e, fa)
	for _, want := range []string{"新規登録する", "既存のアカウントでログインする",
		"Matrix アカウントでログイン", `name="matrix_password"`} {
		if !strings.Contains(body, want) {
			t.Errorf("confirmation page missing %q", want)
		}
	}
	e2 := newEnv(t)
	fa2 := &fakeAuth{}
	e2.p.Auth, e2.p.Accounts, e2.p.Session = fa2, fa2, true
	e2.up.id.Token = "upstream-token"
	body2 := toPrompt(t, e2, fa2)
	if strings.Contains(body2, "Matrix アカウントでログイン") {
		t.Errorf("matrix form shown without configuration")
	}
}

// toMatrixPrompt proves the password at the confirmation and
// returns the link question. Precondition asserted: the question
// names both accounts and nothing was created or associated yet.
func toMatrixPrompt(t *testing.T, e *env, fa *fakeAuth, ml *fakeMatrixLinker) string {
	t.Helper()
	toPrompt(t, e, fa)
	resp, err := e.c.PostForm(e.srv.URL+"/register", url.Values{
		"action": {"matrix"}, "matrix_user": {"existing"}, "matrix_password": {"hunter2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK ||
		!strings.Contains(string(b), "alice@mi.example を @existing:example.org に紐付けますか？") {
		t.Fatalf("expected matrix link question, got %d %s", resp.StatusCode, b)
	}
	if fa.creates != 0 || len(ml.associated) != 0 {
		t.Fatalf("created or associated before the answer: creates=%d associated=%v", fa.creates, ml.associated)
	}
	return string(b)
}

func TestMatrixLinkConfirmAssociatesAndReturnsCode(t *testing.T) {
	e, fa, ml := matrixEnv(t)
	toMatrixPrompt(t, e, fa, ml)
	resp, err := e.c.PostForm(e.srv.URL+"/pending-matrix", url.Values{"action": {"link"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("link: %d %s", resp.StatusCode, b)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("code") == "" {
		t.Fatalf("link did not return a code: %s", loc)
	}
	if len(ml.associated) != 1 || ml.associated[0] != "fedi-bridge @existing:example.org person-sub" {
		t.Errorf("associated %v", ml.associated)
	}
	if fa.creates != 1 || len(fa.matrixLinks) != 1 {
		t.Errorf("creates=%d matrixLinks=%v", fa.creates, fa.matrixLinks)
	}
	if len(e.up.revoked) != 0 {
		t.Errorf("held token revoked instead of stored: %v", e.up.revoked)
	}
}

// The already-linked shape (spec 11): the Matrix account already
// belongs to a person, so confirming adds the account to that
// person — no associate is sent, no person is created, and the code
// and bridge session still come back for the existing person.
func TestMatrixLinkAlreadyLinkedAddsWithoutAssociate(t *testing.T) {
	e, fa, ml := matrixEnv(t)
	fa.matrixExisting = true
	fa.accts = []AccountInfo{{Host: "mi.example", ID: "9x", Acct: "alice@mi.example", Primary: true}}
	toMatrixPrompt(t, e, fa, ml)
	resp, err := e.c.PostForm(e.srv.URL+"/pending-matrix", url.Values{"action": {"link"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("link: %d %s", resp.StatusCode, b)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("code") == "" {
		t.Fatalf("link did not return a code: %s", loc)
	}
	if len(ml.associated) != 0 {
		t.Errorf("associate sent for an already-linked account: %v", ml.associated)
	}
	if fa.creates != 0 || len(fa.matrixLinks) != 1 {
		t.Errorf("creates=%d matrixLinks=%v, want no creation and one link", fa.creates, fa.matrixLinks)
	}
	if len(e.up.revoked) != 0 {
		t.Errorf("held token revoked instead of stored: %v", e.up.revoked)
	}
	// The bridge session belongs to the existing person.
	resp2, err := e.c.Get(e.srv.URL + "/account")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp2.Body)
		t.Fatalf("account page with the new session: %d %s", resp2.StatusCode, b)
	}
}

func TestMatrixLinkDeclineRegistersNothing(t *testing.T) {
	e, fa, ml := matrixEnv(t)
	toMatrixPrompt(t, e, fa, ml)
	resp, err := e.c.PostForm(e.srv.URL+"/pending-matrix", url.Values{"action": {"skip"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("error") != "access_denied" || loc.Query().Get("code") != "" {
		t.Fatalf("decline returned %s, want an error and no code", loc)
	}
	if fa.creates != 0 || len(ml.associated) != 0 {
		t.Errorf("decline created or associated: creates=%d associated=%v", fa.creates, ml.associated)
	}
	if len(e.up.revoked) != 1 || e.up.revoked[0] != "upstream-token" {
		t.Errorf("held token not given back: %v", e.up.revoked)
	}
}

// A refused associate leaves no person and keeps the question, so
// the same confirmation can be retried once the cause is fixed.
func TestMatrixLinkAssociateFailureRetries(t *testing.T) {
	e, fa, ml := matrixEnv(t)
	ml.assocErr = errors.New("admin room unreachable")
	toMatrixPrompt(t, e, fa, ml)
	resp, err := e.c.PostForm(e.srv.URL+"/pending-matrix", url.Values{"action": {"link"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "紐付けますか？") {
		t.Fatalf("failed link: %d %s", resp.StatusCode, b)
	}
	if fa.creates != 0 {
		t.Fatalf("person created despite failed associate: %d", fa.creates)
	}
	ml.assocErr = nil
	resp, err = e.c.PostForm(e.srv.URL+"/pending-matrix", url.Values{"action": {"link"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("code") == "" || fa.creates != 1 {
		t.Fatalf("retry: %s creates=%d", loc, fa.creates)
	}
}

// Wrong passwords get one generic message, and the cap is enforced
// server-side: after it, even the right password is refused within
// this confirmation.
func TestMatrixPasswordAttemptsCapped(t *testing.T) {
	e, fa, ml := matrixEnv(t)
	toPrompt(t, e, fa)
	for i := 0; i < maxMatrixAttempts; i++ {
		resp, err := e.c.PostForm(e.srv.URL+"/register", url.Values{
			"action": {"matrix"}, "matrix_user": {"existing"}, "matrix_password": {"wrong"}})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), "Matrix ID かパスワードが違います。") {
			t.Fatalf("attempt %d: %s", i, b)
		}
	}
	if ml.proofs != maxMatrixAttempts {
		t.Fatalf("proofs %d, want %d", ml.proofs, maxMatrixAttempts)
	}
	resp, err := e.c.PostForm(e.srv.URL+"/register", url.Values{
		"action": {"matrix"}, "matrix_user": {"existing"}, "matrix_password": {"hunter2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), "試行回数の上限") {
		t.Fatalf("over-cap attempt not refused: %s", b)
	}
	if ml.proofs != maxMatrixAttempts {
		t.Errorf("proof sent past the cap: %d", ml.proofs)
	}
	if fa.creates != 0 {
		t.Errorf("created during refused proofs: %d", fa.creates)
	}
}
