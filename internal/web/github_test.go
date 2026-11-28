package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/velixio/idlogin/internal/config"
	"github.com/velixio/idlogin/internal/zitadel"
)

// fakeGitHub answers GET /user/emails for one token.
func fakeGitHub(t *testing.T, token, body string, status int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/user/emails" || r.Header.Get("Authorization") != "Bearer "+token ||
			r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			http.Error(w, "bad request", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestGitHubEmailCheck(t *testing.T) {
	idps := []config.IDP{{Key: "github", ID: "idp-gh", EmailCheck: "github"}}
	list := `[{"email":"other@example.com","verified":true,"primary":false},{"email":"Octo@Example.com","verified":true,"primary":true}]`
	run := func(t *testing.T, e *env, gh string, it zitadel.Intent) (page, string) {
		e.web.githubAPI = gh
		b := e.browser()
		ar := e.z.newAuthRequest("web", nil, nil, "")
		p := b.post(b.start(ar), "/login/idp", url.Values{"provider": {"github"}})
		u, _ := url.Parse(p.location)
		it.IDPID = "idp-gh"
		id, tok := e.z.finishIntent(it)
		return b.get(u.Query().Get("success") + "&id=" + url.QueryEscape(id) + "&token=" + url.QueryEscape(tok)), ar
	}
	// Zitadel reports every GitHub email as verified; only the API decides.
	base := zitadel.Intent{ExtID: "gh-1", Email: "octo@example.com", Verified: true, AccessToken: "gho_tok"}

	t.Run("verified address links the existing user", func(t *testing.T) {
		e := newEnv(t, brandCfg{IDPs: idps})
		u := e.z.addUser("octo@example.com", "Secret-123", true)
		gh, _ := fakeGitHub(t, "gho_tok", list, 200)
		p, ar := run(t, e, gh.URL, base)
		mustCallback(t, p, ar)
		if e.z.links["idp-gh|gh-1"] != u.UserID {
			t.Fatal("not linked")
		}
	})
	t.Run("verified address creates a user", func(t *testing.T) {
		e := newEnv(t, brandCfg{Registration: true, IDPs: idps})
		gh, _ := fakeGitHub(t, "gho_tok", list, 200)
		p, ar := run(t, e, gh.URL, base)
		mustCallback(t, p, ar)
		if e.z.user("octo@example.com") == nil {
			t.Fatal("no user")
		}
	})
	for name, c := range map[string]struct {
		body   string
		status int
	}{
		"unverified address": {`[{"email":"octo@example.com","verified":false,"primary":true}]`, 200},
		"address not listed": {`[{"email":"other@example.com","verified":true}]`, 200},
		"api error":          {`{"message":"Bad credentials"}`, 401},
		"malformed answer":   {`not json`, 200},
		"oversized answer":   {`[{"email":"octo@example.com","verified":true,"pad":"` + strings.Repeat("x", 70<<10) + `"}]`, 200},
		"suffix of an entry": {`[{"email":"xocto@example.com","verified":true}]`, 200},
	} {
		t.Run(name+" does not link or create", func(t *testing.T) {
			e := newEnv(t, brandCfg{Registration: true, IDPs: idps})
			e.z.addUser("octo@example.com", "Secret-123", true)
			gh, _ := fakeGitHub(t, "gho_tok", c.body, c.status)
			p, _ := run(t, e, gh.URL, base)
			mustContain(t, p, "This address can&#39;t be used to sign in.")
			if len(e.z.links) != 0 || e.z.sessionCount() != 0 {
				t.Fatal("signed in without a verified address")
			}
		})
	}
	t.Run("github unreachable does not link", func(t *testing.T) {
		e := newEnv(t, brandCfg{IDPs: idps})
		e.z.addUser("octo@example.com", "Secret-123", true)
		gh, _ := fakeGitHub(t, "gho_tok", list, 200)
		url := gh.URL
		gh.Close()
		p, _ := run(t, e, url, base)
		mustContain(t, p, "This address can&#39;t be used to sign in.")
		if len(e.z.links) != 0 {
			t.Fatal("linked")
		}
	})
	t.Run("already linked user still signs in when the check fails", func(t *testing.T) {
		e := newEnv(t, brandCfg{IDPs: idps})
		u := e.z.addUser("octo@example.com", "Secret-123", true)
		e.z.links["idp-gh|gh-1"] = u.UserID
		gh, _ := fakeGitHub(t, "gho_tok", `{}`, 500)
		p, ar := run(t, e, gh.URL, base)
		mustCallback(t, p, ar)
	})
	t.Run("other providers are not checked", func(t *testing.T) {
		e := newEnv(t, brandCfg{IDPs: []config.IDP{{Key: "github", ID: "idp-gh"}}})
		u := e.z.addUser("octo@example.com", "Secret-123", true)
		gh, calls := fakeGitHub(t, "gho_tok", `[]`, 200)
		p, ar := run(t, e, gh.URL, base)
		mustCallback(t, p, ar)
		if calls.Load() != 0 || e.z.links["idp-gh|gh-1"] != u.UserID {
			t.Fatal("GitHub API called without email_check")
		}
	})
}
