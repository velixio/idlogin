package web

import (
	"github.com/velixio/idlogin/internal/config"
	"net/url"
	"strings"
	"testing"
)

// codeSignIn walks a passwordless user from the email step to the code step
// and enters the mailed code.
func codeSignIn(t *testing.T, e *env, b *browser, ar, email string) page {
	t.Helper()
	p := b.post(b.start(ar), "/login/email", url.Values{"email": {email}})
	mustContain(t, p, "Check your email")
	return b.post(p, "/login/code", url.Values{"code": {e.mail.lastCode(t, email)}})
}

func TestOfferPasswordAfterCode(t *testing.T) {
	t.Run("sign-in by code, set a password, then finish", func(t *testing.T) {
		e := newEnv(t, brandCfg{})
		u := e.z.addUser("code@example.com", "", true)
		b := e.browser()
		ar := e.z.newAuthRequest("web", nil, nil, "")
		p := codeSignIn(t, e, b, ar, "code@example.com")
		mustContain(t, p, "Choose a password for next time", "at least 8")
		if strings.Contains(p.body, "Not now") {
			t.Fatal("the password step must not offer a skip")
		}
		if e.z.sessionCount() != 1 {
			t.Fatal("session should exist but the auth request not be finished")
		}
		mails := e.mail.count()
		p = b.post(p, "/login/set-password", url.Values{"password": {"Secret-123"}, "password_confirm": {"Secret-124"}})
		mustContain(t, p, "The passwords do not match.")
		p = b.post(p, "/login/set-password", url.Values{"password": {"short"}, "password_confirm": {"short"}})
		mustContain(t, p, "Choose a password for next time")
		if u.password != "" {
			t.Fatal("weak password stored")
		}
		p = b.post(p, "/login/set-password", url.Values{"password": {"Secret-123"}, "password_confirm": {"Secret-123"}})
		mustCallback(t, p, ar)
		if u.password != "Secret-123" || e.mail.count() != mails {
			t.Fatalf("password %q, mails %d -> %d", u.password, mails, e.mail.count())
		}
	})
	t.Run("a password is required: skipping is refused", func(t *testing.T) {
		e := newEnv(t, brandCfg{})
		u := e.z.addUser("code@example.com", "", true)
		b := e.browser()
		ar := e.z.newAuthRequest("web", nil, nil, "")
		p := codeSignIn(t, e, b, ar, "code@example.com")
		p = b.post(p, "/login/set-password", url.Values{"action": {"skip"}})
		mustContain(t, p, "Choose a password", "Enter a password")
		if u.password != "" || strings.Contains(p.location, "callback") {
			t.Fatal("skip must not finish the sign-in")
		}
		mustCallback(t, b.post(p, "/login/set-password", url.Values{"password": {"Secret-123"}, "password_confirm": {"Secret-123"}}), ar)
	})
	t.Run("sign-up by code offers it too", func(t *testing.T) {
		e := newEnv(t, brandCfg{Registration: true})
		b := e.browser()
		ar := e.z.newAuthRequest("web", nil, nil, "")
		p := codeSignIn(t, e, b, ar, "new@example.com")
		mustContain(t, p, "Choose a password for next time")
		p = b.post(p, "/login/set-password", url.Values{"password": {"Secret-123"}, "password_confirm": {"Secret-123"}})
		mustCallback(t, p, ar)
		if u := e.z.user("new@example.com"); u == nil || u.password != "Secret-123" {
			t.Fatalf("user %+v", u)
		}
	})
	t.Run("not offered to a user who has a password", func(t *testing.T) {
		e := newEnv(t, brandCfg{})
		e.z.addUser("pw@example.com", "Secret-123", true)
		b := e.browser()
		ar := e.z.newAuthRequest("web", nil, nil, "")
		p := b.post(b.start(ar), "/login/email", url.Values{"email": {"pw@example.com"}})
		p = b.post(p, "/login/password", url.Values{"action": {"code"}})
		mustCallback(t, b.post(p, "/login/code", url.Values{"code": {e.mail.lastCode(t, "pw@example.com")}}), ar)
	})
	t.Run("not offered after a password sign-in", func(t *testing.T) {
		e := newEnv(t, brandCfg{})
		e.z.addUser("pw@example.com", "Secret-123", true)
		signInWithPassword(t, e, e.browser(), "pw@example.com", "Secret-123", false)
	})
	t.Run("offered after TOTP, not before", func(t *testing.T) {
		e := newEnv(t, brandCfg{})
		u := e.z.addUser("op@example.com", "", true)
		u.totp = "424242"
		b := e.browser()
		ar := e.z.newAuthRequest("web", nil, nil, "")
		p := codeSignIn(t, e, b, ar, "op@example.com")
		mustContain(t, p, "Two-step verification")
		p = b.post(p, "/login/totp", url.Values{"otp": {"424242"}})
		mustContain(t, p, "Choose a password for next time")
		mustCallback(t, b.post(p, "/login/set-password", url.Values{"password": {"Secret-123"}, "password_confirm": {"Secret-123"}}), ar)
	})
	t.Run("only reachable right after a code", func(t *testing.T) {
		e := newEnv(t, brandCfg{})
		u := e.z.addUser("code@example.com", "", true)
		b := e.browser()
		ar := e.z.newAuthRequest("web", nil, nil, "")
		p := b.post(b.start(ar), "/login/email", url.Values{"email": {"code@example.com"}})
		// Still on the code step: the page redirects back, the POST sets nothing.
		if g := b.get("/login/set-password?authRequest=" + url.QueryEscape(ar)); strings.Contains(g.body, "Choose a password") {
			t.Fatal("page shown before the code")
		}
		p = b.post(p, "/login/set-password", url.Values{"password": {"Secret-123"}, "password_confirm": {"Secret-123"}})
		if u.password != "" || e.z.sessionCount() != 0 {
			t.Fatal("password set without a code")
		}
	})
	t.Run("needs the flow's CSRF token", func(t *testing.T) {
		e := newEnv(t, brandCfg{})
		u := e.z.addUser("code@example.com", "", true)
		b := e.browser()
		ar := e.z.newAuthRequest("web", nil, nil, "")
		p := codeSignIn(t, e, b, ar, "code@example.com")
		p = b.post(p, "/login/set-password", url.Values{"csrf": {"nope"}, "password": {"Secret-123"}, "password_confirm": {"Secret-123"}})
		if p.status != 403 || u.password != "" {
			t.Fatalf("status %d, password %q", p.status, u.password)
		}
	})
	t.Run("one flow cannot be used twice", func(t *testing.T) {
		e := newEnv(t, brandCfg{})
		u := e.z.addUser("code@example.com", "", true)
		b := e.browser()
		ar := e.z.newAuthRequest("web", nil, nil, "")
		p := codeSignIn(t, e, b, ar, "code@example.com")
		mustCallback(t, b.post(p, "/login/set-password", url.Values{"password": {"Secret-123"}, "password_confirm": {"Secret-123"}}), ar)
		p = b.post(p, "/login/set-password", url.Values{"password": {"Other-456"}, "password_confirm": {"Other-456"}})
		if u.password != "Secret-123" {
			t.Fatal("password changed after the flow ended")
		}
	})
}

func TestEmailStepListsIDPsFirst(t *testing.T) {
	e := newEnv(t, brandCfg{IDPs: idpsForTest()})
	p := e.browser().start(e.z.newAuthRequest("web", nil, nil, ""))
	g, em, sep := strings.Index(p.body, `id="social-google"`), strings.Index(p.body, `name="email"`), strings.Index(p.body, "Or use your email")
	if g < 0 || sep < 0 || em < 0 || !(g < sep && sep < em) {
		t.Fatalf("order: google %d, separator %d, email %d", g, sep, em)
	}
	mustContain(t, p, "otherwise we email you a code")
}

func idpsForTest() []config.IDP { return []config.IDP{{Key: "google", ID: "idp-google"}} }
