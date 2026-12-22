package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/velixio/idlogin/internal/zitadel"
)

const nativeClient = "phone-app"

type nativeReply struct {
	Status   int
	Step     string `json:"step"`
	Flow     string `json:"flow"`
	Callback string `json:"callback"`
	Error    string `json:"error"`
	Retry    string
}

// nativeEnv starts a test server with the API enabled for one allowed client.
func nativeEnv(t *testing.T, registration bool) *env {
	t.Helper()
	e := newEnv(t, brandCfg{Registration: registration, Extra: map[string]any{"native_api_clients": []string{nativeClient}}})
	e.z.native[nativeClient] = true
	return e
}

// nativeRaw posts to an API path with exact headers and decodes the reply.
func (e *env) nativeRaw(path string, body any, headers map[string]string) nativeReply {
	e.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := nativeReply{Status: resp.StatusCode, Retry: resp.Header.Get("Retry-After")}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		e.t.Fatalf("Cache-Control = %q", got)
	}
	if len(resp.Cookies()) != 0 {
		e.t.Fatalf("native API set cookies: %v", resp.Cookies())
	}
	return out
}

// nativeStart calls the start endpoint.
func (e *env) nativeStart(ar, email string) nativeReply {
	e.t.Helper()
	return e.nativeRaw("/login/native/start", map[string]string{"auth_request": ar, "email": email}, nil)
}

// nativeCode calls the code endpoint.
func (e *env) nativeCode(flow, code string) nativeReply {
	e.t.Helper()
	return e.nativeRaw("/login/native/code", map[string]string{"flow": flow, "code": code}, nil)
}

// wantStep fails the test unless the reply is a success at step.
func wantStep(t *testing.T, r nativeReply, step string) {
	t.Helper()
	if r.Status != http.StatusOK || r.Step != step {
		t.Fatalf("want step %q, got %+v", step, r)
	}
}

// wantError fails the test unless the reply has this status and error code.
func wantError(t *testing.T, r nativeReply, status int, code string) {
	t.Helper()
	if r.Status != status || r.Error != code {
		t.Fatalf("want %d %q, got %+v", status, code, r)
	}
}

// wrongCode returns a valid-looking code that differs from right.
func wrongCode(right string) string {
	if right == "000000" {
		return "111111"
	}
	return "000000"
}

// TestNativeNewEmailSignsUpAfterCode covers sign-up with a new address.
func TestNativeNewEmailSignsUpAfterCode(t *testing.T) {
	e := nativeEnv(t, true)
	ar := e.z.newAuthRequest(nativeClient, []string{zitadel.PromptLogin}, nil, "")
	r := e.nativeStart(ar, "New@Example.com")
	wantStep(t, r, "code")
	if e.z.userCount() != 0 {
		t.Fatal("account created before the code was entered")
	}
	done := e.nativeCode(r.Flow, " "+e.mail.lastCode(t, "new@example.com")+" ")
	wantStep(t, done, "done")
	if !strings.HasPrefix(done.Callback, "https://rp.test/cb?code=c-"+ar) {
		t.Fatalf("callback = %q", done.Callback)
	}
	if u := e.z.user("new@example.com"); u == nil || !u.Human.Email.IsVerified {
		t.Fatal("verified account not created")
	}
}

// TestNativePasswordUserGetsCode checks a password account still signs in by code.
func TestNativePasswordUserGetsCode(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.addUser("pw@example.com", "Secret-123", true)
	ar := e.z.newAuthRequest(nativeClient, nil, nil, "")
	r := e.nativeStart(ar, "pw@example.com")
	wantStep(t, r, "code")
	wantStep(t, e.nativeCode(r.Flow, e.mail.lastCode(t, "pw@example.com")), "done")
}

// TestNativeConsentPromptDoesNotBlockAllowedClient checks a consent prompt adds no step.
func TestNativeConsentPromptDoesNotBlockAllowedClient(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.addUser("c@example.com", "", true)
	ar := e.z.newAuthRequest(nativeClient, []string{zitadel.PromptConsent}, nil, "")
	r := e.nativeStart(ar, "c@example.com")
	wantStep(t, e.nativeCode(r.Flow, e.mail.lastCode(t, "c@example.com")), "done")
}

// TestNativeTOTPStepRequired checks an authenticator account must pass that step.
func TestNativeTOTPStepRequired(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.addUser("totp@example.com", "", true).totp = "424242"
	ar := e.z.newAuthRequest(nativeClient, nil, nil, "")
	r := e.nativeStart(ar, "totp@example.com")
	next := e.nativeCode(r.Flow, e.mail.lastCode(t, "totp@example.com"))
	wantStep(t, next, "totp")
	if next.Callback != "" {
		t.Fatal("callback issued before TOTP")
	}
	totp := func(code string) nativeReply {
		return e.nativeRaw("/login/native/totp", map[string]string{"flow": next.Flow, "code": code}, nil)
	}
	wantError(t, totp("111111"), http.StatusUnprocessableEntity, "wrong_code")
	wantStep(t, totp("424242"), "done")
}

// TestNativeRejectsBrowserRequests checks the API refuses browser requests.
func TestNativeRejectsBrowserRequests(t *testing.T) {
	e := nativeEnv(t, true)
	for name, headers := range map[string]map[string]string{
		"origin": {"Origin": e.srv.URL}, "fetch": {"Sec-Fetch-Site": "same-origin"},
		"referer": {"Referer": e.srv.URL + "/"}, "form": {"Content-Type": "text/plain"},
	} {
		t.Run(name, func(t *testing.T) {
			ar := e.z.newAuthRequest(nativeClient, nil, nil, "")
			r := e.nativeRaw("/login/native/start", map[string]string{"auth_request": ar, "email": "a@example.com"}, headers)
			if r.Status != http.StatusForbidden {
				t.Fatalf("got %+v", r)
			}
			if e.mail.count() != 0 {
				t.Fatal("mail sent")
			}
		})
	}
}

// TestNativeClientAllowlist checks clients outside the list are refused.
func TestNativeClientAllowlist(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.native["other"] = true
	wantError(t, e.nativeStart(e.z.newAuthRequest("other", nil, nil, ""), "a@example.com"), http.StatusForbidden, "client_not_allowed")
	e.z.native[nativeClient] = false
	wantError(t, e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "a@example.com"), http.StatusForbidden, "client_not_allowed")
	if e.mail.count() != 0 {
		t.Fatal("mail sent")
	}
}

// TestNativeOffByDefault checks the API is closed unless configured.
func TestNativeOffByDefault(t *testing.T) {
	e := newEnv(t, brandCfg{Registration: true})
	e.z.native[nativeClient] = true
	wantError(t, e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "a@example.com"), http.StatusForbidden, "client_not_allowed")
}

// TestNativeInputErrors covers invalid request input.
func TestNativeInputErrors(t *testing.T) {
	e := nativeEnv(t, true)
	ar := e.z.newAuthRequest(nativeClient, nil, nil, "")
	wantError(t, e.nativeStart(ar, "not an address"), http.StatusUnprocessableEntity, "invalid_email")
	wantError(t, e.nativeStart("nope", "a@example.com"), http.StatusGone, "expired")
	wantError(t, e.nativeCode("forged", "123456"), http.StatusGone, "expired")
}

// TestNativeWrongCodeLocks checks repeated wrong codes lock the attempt.
func TestNativeWrongCodeLocks(t *testing.T) {
	e := nativeEnv(t, true)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "a@example.com")
	bad := wrongCode(e.mail.lastCode(t, "a@example.com"))
	wantError(t, e.nativeCode(r.Flow, bad), http.StatusUnprocessableEntity, "wrong_code")
	var last nativeReply
	for i := 0; i < 10; i++ {
		last = e.nativeCode(r.Flow, bad)
	}
	wantError(t, last, http.StatusUnprocessableEntity, "code_locked")
	wantError(t, e.nativeCode(r.Flow, e.mail.lastCode(t, "a@example.com")), http.StatusUnprocessableEntity, "code_locked")
}

// TestNativeExpiredCode checks an expired code is refused.
func TestNativeExpiredCode(t *testing.T) {
	e := nativeEnv(t, true)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "a@example.com")
	e.clock.add(CodeTTL + time.Second)
	wantError(t, e.nativeCode(r.Flow, e.mail.lastCode(t, "a@example.com")), http.StatusUnprocessableEntity, "code_expired")
}

// TestNativeRateLimited checks too many requests are limited.
func TestNativeRateLimited(t *testing.T) {
	e := nativeEnv(t, true)
	ar := e.z.newAuthRequest(nativeClient, nil, nil, "")
	var last nativeReply
	for i := 0; i < DefaultLimits.SendsPerAddress.Max+1; i++ {
		last = e.nativeStart(ar, "a@example.com")
	}
	wantError(t, last, http.StatusTooManyRequests, "rate_limited")
	if last.Retry == "" {
		t.Fatal("no Retry-After")
	}
}

// TestNativeResendInvalidatesOldCode checks a resend replaces the earlier code.
func TestNativeResendInvalidatesOldCode(t *testing.T) {
	e := nativeEnv(t, true)
	first := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "a@example.com")
	oldCode := e.mail.lastCode(t, "a@example.com")
	second := e.nativeRaw("/login/native/resend", map[string]string{"flow": first.Flow}, nil)
	wantStep(t, second, "code")
	if second.Flow == first.Flow || e.mail.count() != 2 {
		t.Fatalf("resend did not issue a new code: %+v", second)
	}
	newCode := e.mail.lastCode(t, "a@example.com")
	if oldCode != newCode {
		if r := e.nativeCode(second.Flow, oldCode); r.Step == "done" {
			t.Fatal("old code still works")
		}
	}
	if r := e.nativeCode(first.Flow, oldCode); r.Step == "done" {
		t.Fatal("old flow and code still work")
	}
	wantStep(t, e.nativeCode(second.Flow, newCode), "done")
}

// TestNativeFlowNotInterchangeableWithCookie checks API flows and browser cookies can't stand in for each other.
func TestNativeFlowNotInterchangeableWithCookie(t *testing.T) {
	e := nativeEnv(t, true)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "a@example.com")
	b := brandForTest(t, e)
	var f flow
	if err := e.web.sealer.Open(cookieName(b, "idl-f-x"), r.Flow, &f); err == nil {
		t.Fatal("API flow opens as a browser cookie")
	}
	sealed, err := e.web.sealer.Seal(cookieName(b, "idl-f-x"), newFlow("V2_1"), flowTTL)
	if err != nil {
		t.Fatal(err)
	}
	wantError(t, e.nativeCode(sealed, "123456"), http.StatusGone, "expired")
}

// TestNativeReplayAfterFinalizeExpired checks a finished flow can't be replayed.
func TestNativeReplayAfterFinalizeExpired(t *testing.T) {
	e := nativeEnv(t, true)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "a@example.com")
	code := e.mail.lastCode(t, "a@example.com")
	wantStep(t, e.nativeCode(r.Flow, code), "done")
	wantError(t, e.nativeCode(r.Flow, code), http.StatusGone, "expired")
}

// TestNativeDisabledAndAmbiguousNeutral checks locked and unknown accounts get the same answer and no mail.
func TestNativeDisabledAndAmbiguousNeutral(t *testing.T) {
	e := nativeEnv(t, false)
	e.z.addUser("locked@example.com", "", true).State = zitadel.UserStateLocked
	for _, email := range []string{"locked@example.com", "nobody@example.com"} {
		r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), email)
		wantError(t, r, http.StatusForbidden, "unavailable")
	}
	if e.mail.count() != 0 {
		t.Fatal("mail sent")
	}
}

// TestNativeLeavesNoBrowserSession checks API sign-in remembers no browser session.
func TestNativeLeavesNoBrowserSession(t *testing.T) {
	e := nativeEnv(t, true)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "a@example.com")
	wantStep(t, e.nativeCode(r.Flow, e.mail.lastCode(t, "a@example.com")), "done")
	b := e.browser()
	if list := e.web.browserSessionsForTest(t, b); len(list) != 0 {
		t.Fatalf("browser sessions: %v", list)
	}
}

// TestWebPasswordStepUnchanged checks the web pages still ask for a password.
func TestWebPasswordStepUnchanged(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.addUser("pw@example.com", "Secret-123", true)
	b := e.browser()
	p := b.post(b.start(e.z.newAuthRequest("web", nil, nil, "")), "/login/email", map[string][]string{"email": {"pw@example.com"}})
	mustContain(t, p, "Enter your password")
}

// reviewEnv starts a test server with one fixed-code review login.
func reviewEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t, brandCfg{Registration: true,
		Extra: map[string]any{"native_api_clients": []string{nativeClient}, "native_review_logins_file": "review.json"},
		Files: map[string][]byte{"review.json": []byte(`[{"email":"Review@Example.com","code":"314159"}]`)}})
	e.z.native[nativeClient] = true
	e.z.addUser("review@example.com", "", true)
	return e
}

// TestReviewLoginUsesFixedCodeWithoutMail checks a review login signs in with its code and no mail.
func TestReviewLoginUsesFixedCodeWithoutMail(t *testing.T) {
	e := reviewEnv(t)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "review@example.com")
	wantStep(t, r, "code")
	if e.mail.count() != 0 {
		t.Fatal("review login sent mail")
	}
	wantStep(t, e.nativeCode(r.Flow, "314159"), "done")
}

// TestReviewLoginResendKeepsFixedCode checks a resend keeps the fixed code.
func TestReviewLoginResendKeepsFixedCode(t *testing.T) {
	e := reviewEnv(t)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "review@example.com")
	again := e.nativeRaw("/login/native/resend", map[string]string{"flow": r.Flow}, nil)
	wantStep(t, again, "code")
	if e.mail.count() != 0 {
		t.Fatal("review login sent mail")
	}
	wantStep(t, e.nativeCode(again.Flow, "314159"), "done")
}

// TestReviewLoginOnlyOnNativeAPI checks the web pages ignore review logins.
func TestReviewLoginOnlyOnNativeAPI(t *testing.T) {
	e := reviewEnv(t)
	b := e.browser()
	p := b.post(b.start(e.z.newAuthRequest("web", nil, nil, "")), "/login/email", map[string][]string{"email": {"review@example.com"}})
	p = b.post(p, "/login/code", map[string][]string{"code": {"314159"}})
	if p.status == http.StatusSeeOther {
		t.Fatal("fixed code accepted by the web flow")
	}
	if e.mail.count() != 1 {
		t.Fatalf("web flow mails a normal code, sent %d", e.mail.count())
	}
}

// TestReviewLoginWrongCodeStillLocks checks review logins lock like any other.
func TestReviewLoginWrongCodeStillLocks(t *testing.T) {
	e := reviewEnv(t)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "review@example.com")
	var last nativeReply
	for i := 0; i < 10; i++ {
		last = e.nativeCode(r.Flow, "000000")
	}
	wantError(t, last, http.StatusUnprocessableEntity, "code_locked")
	wantError(t, e.nativeCode(r.Flow, "314159"), http.StatusUnprocessableEntity, "code_locked")
}

// TestReviewLoginAbsentByDefault checks no review login exists unless configured.
func TestReviewLoginAbsentByDefault(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.addUser("review@example.com", "", true)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "review@example.com")
	if e.mail.count() != 1 {
		t.Fatal("normal address did not get mail")
	}
	if got := e.mail.lastCode(t, "review@example.com"); got != "314159" {
		wantError(t, e.nativeCode(r.Flow, "314159"), http.StatusUnprocessableEntity, "wrong_code")
	}
}

// nativeStartMethods calls the start endpoint with the methods the app offers.
func (e *env) nativeStartMethods(ar, email string, methods []string) nativeReply {
	e.t.Helper()
	return e.nativeRaw("/login/native/start", map[string]any{"auth_request": ar, "email": email, "methods": methods}, nil)
}

// nativePassword calls the password endpoint.
func (e *env) nativePassword(flow, password string) nativeReply {
	e.t.Helper()
	return e.nativeRaw("/login/native/password", map[string]string{"flow": flow, "password": password}, nil)
}

// nativePasswordStart starts a flow that waits for the password of a new password account.
func nativePasswordStart(t *testing.T, e *env, email string) nativeReply {
	t.Helper()
	e.z.addUser(email, "Secret-123", true)
	r := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), email, []string{"code", "password"})
	wantStep(t, r, "password")
	return r
}

// TestNativePasswordStepOffered checks only a password account asked with methods gets the password step, and no mail.
func TestNativePasswordStepOffered(t *testing.T) {
	e := nativeEnv(t, true)
	nativePasswordStart(t, e, "pw@example.com")
	if e.mail.count() != 0 {
		t.Fatal("password step sent mail")
	}
	e.z.addUser("nopw@example.com", "", true)
	for _, email := range []string{"nopw@example.com", "new@example.com"} {
		r := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), email, []string{"password"})
		wantStep(t, r, "code")
		wantStep(t, e.nativeCode(r.Flow, e.mail.lastCode(t, email)), "done")
	}
}

// TestNativeStartWithoutPasswordMethodUnchanged checks old requests and code-only apps still get a code.
func TestNativeStartWithoutPasswordMethodUnchanged(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.addUser("pw@example.com", "Secret-123", true)
	for i, methods := range [][]string{nil, {}, {"code"}} {
		ar := e.z.newAuthRequest(nativeClient, nil, nil, "")
		var r nativeReply
		if methods == nil {
			r = e.nativeStart(ar, "pw@example.com")
		} else {
			r = e.nativeStartMethods(ar, "pw@example.com", methods)
		}
		wantStep(t, r, "code")
		if e.mail.count() != i+1 {
			t.Fatalf("methods %v: %d mails", methods, e.mail.count())
		}
	}
}

// TestNativePasswordSignsIn checks a right password returns the callback.
func TestNativePasswordSignsIn(t *testing.T) {
	e := nativeEnv(t, true)
	r := nativePasswordStart(t, e, "pw@example.com")
	done := e.nativePassword(r.Flow, "Secret-123")
	wantStep(t, done, "done")
	if !strings.HasPrefix(done.Callback, "https://rp.test/cb?code=c-") {
		t.Fatalf("callback = %q", done.Callback)
	}
	wantError(t, e.nativePassword(r.Flow, "Secret-123"), http.StatusGone, "expired")
	if list := e.web.browserSessionsForTest(t, e.browser()); len(list) != 0 {
		t.Fatalf("browser sessions: %v", list)
	}
}

// TestNativePasswordTOTP checks TOTP still follows a right password.
func TestNativePasswordTOTP(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.addUser("totp@example.com", "Secret-123", true).totp = "424242"
	r := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), "totp@example.com", []string{"password"})
	wantStep(t, r, "password")
	next := e.nativePassword(r.Flow, "Secret-123")
	wantStep(t, next, "totp")
	if next.Callback != "" {
		t.Fatal("callback issued before TOTP")
	}
	wantStep(t, e.nativeRaw("/login/native/totp", map[string]string{"flow": next.Flow, "code": "424242"}, nil), "done")
}

// TestNativeWrongPassword checks a wrong or empty password is refused and the flow stays usable.
func TestNativeWrongPassword(t *testing.T) {
	e := nativeEnv(t, true)
	r := nativePasswordStart(t, e, "pw@example.com")
	wantError(t, e.nativePassword(r.Flow, "nope"), http.StatusUnprocessableEntity, "wrong_password")
	wantError(t, e.nativePassword(r.Flow, ""), http.StatusUnprocessableEntity, "wrong_password")
	wantStep(t, e.nativePassword(r.Flow, "Secret-123"), "done")
}

// TestNativePasswordRateLimited checks the per-account password limit of the pages applies.
func TestNativePasswordRateLimited(t *testing.T) {
	e := nativeEnv(t, true)
	r := nativePasswordStart(t, e, "pw@example.com")
	for i := 0; i < DefaultLimits.PasswordPerAccount.Max; i++ {
		wantError(t, e.nativePassword(r.Flow, "nope"), http.StatusUnprocessableEntity, "wrong_password")
	}
	last := e.nativePassword(r.Flow, "Secret-123")
	wantError(t, last, http.StatusTooManyRequests, "rate_limited")
	if last.Retry == "" {
		t.Fatal("no Retry-After")
	}
	// The limit is per account, so a new flow is limited too.
	again := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), "pw@example.com", []string{"password"})
	wantError(t, e.nativePassword(again.Flow, "Secret-123"), http.StatusTooManyRequests, "rate_limited")
	// The web pages share the counter.
	b := e.browser()
	p := b.post(b.start(e.z.newAuthRequest("web", nil, nil, "")), "/login/email", map[string][]string{"email": {"pw@example.com"}})
	p = b.post(p, "/login/password", map[string][]string{"password": {"Secret-123"}})
	if p.status != http.StatusTooManyRequests {
		t.Fatalf("web password not limited: %d", p.status)
	}
}

// TestNativePasswordResendSwitchesToCode checks "send me a code instead".
func TestNativePasswordResendSwitchesToCode(t *testing.T) {
	e := nativeEnv(t, true)
	r := nativePasswordStart(t, e, "pw@example.com")
	code := e.nativeRaw("/login/native/resend", map[string]string{"flow": r.Flow}, nil)
	wantStep(t, code, "code")
	if e.mail.count() != 1 {
		t.Fatalf("%d mails", e.mail.count())
	}
	wantError(t, e.nativePassword(code.Flow, "Secret-123"), http.StatusGone, "expired")
	wantStep(t, e.nativeCode(code.Flow, e.mail.lastCode(t, "pw@example.com")), "done")
}

// TestNativePasswordStepGuards checks each route only takes flows at its own step.
func TestNativePasswordStepGuards(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.addUser("nopw@example.com", "", true)
	codeFlow := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), "nopw@example.com", []string{"password"})
	wantStep(t, codeFlow, "code")
	wantError(t, e.nativePassword(codeFlow.Flow, "anything"), http.StatusGone, "expired")
	pw := nativePasswordStart(t, e, "pw@example.com")
	wantError(t, e.nativeCode(pw.Flow, "123456"), http.StatusGone, "expired")
	wantError(t, e.nativeRaw("/login/native/totp", map[string]string{"flow": pw.Flow, "code": "123456"}, nil), http.StatusGone, "expired")
	wantError(t, e.nativePassword("forged", "Secret-123"), http.StatusGone, "expired")
}

// TestNativePasswordClientAllowlist checks the allowlist holds for the password step.
func TestNativePasswordClientAllowlist(t *testing.T) {
	e := nativeEnv(t, true)
	e.z.addUser("pw@example.com", "Secret-123", true)
	e.z.native["other"] = true
	wantError(t, e.nativeStartMethods(e.z.newAuthRequest("other", nil, nil, ""), "pw@example.com", []string{"password"}),
		http.StatusForbidden, "client_not_allowed")
	f := newFlow(e.z.newAuthRequest("other", nil, nil, ""))
	f.Native, f.ClientID, f.Email, f.UserID, f.Step = true, "other", "pw@example.com", e.z.user("pw@example.com").UserID, stepPassword
	sealed, err := e.web.sealer.Seal(nativeFlowPurpose(brandForTest(t, e)), f, flowTTL)
	if err != nil {
		t.Fatal(err)
	}
	wantError(t, e.nativePassword(sealed, "Secret-123"), http.StatusForbidden, "client_not_allowed")
	wantError(t, e.nativeRaw("/login/native/resend", map[string]string{"flow": sealed}, nil), http.StatusForbidden, "client_not_allowed")
	wantError(t, e.nativeRaw("/login/native/password", map[string]string{"flow": sealed, "password": "x"},
		map[string]string{"Origin": e.srv.URL}), http.StatusForbidden, "")
	if e.mail.count() != 0 {
		t.Fatal("mail sent")
	}
}

// TestNativePasswordNotForReviewLogins checks review logins stay code-only with methods.
func TestNativePasswordNotForReviewLogins(t *testing.T) {
	e := reviewEnv(t)
	e.z.user("review@example.com").password = "Secret-123"
	r := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), "review@example.com", []string{"password"})
	wantStep(t, r, "code")
	wantStep(t, e.nativeCode(r.Flow, "314159"), "done")
}

// TestNativeReviewOrgPasswordCheckedByVssaas checks a review organization user
// offered a password gets the password step, no mail, and that vssaas, not
// Zitadel, decides the password.
func TestNativeReviewOrgPasswordCheckedByVssaas(t *testing.T) {
	e, fc, uid := hookEnv(t, true)
	e.z.user("reviewer@example.com").password = "Zitadel-Secret-1" // never consulted
	r := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), "reviewer@example.com", []string{"password"})
	wantStep(t, r, "password")
	fc.set("wrong", http.StatusOK)
	wantError(t, e.nativePassword(r.Flow, "Zitadel-Secret-1"), http.StatusUnprocessableEntity, "wrong_password")
	fc.set("ok", http.StatusOK)
	wantStep(t, e.nativePassword(r.Flow, "abcdefghjkmnpqrs"), "done")
	if e.mail.count() != 0 {
		t.Fatal("mail sent")
	}
	calls := fc.callList()
	if len(calls) != 2 || calls[1]["zitadel_user_id"] != uid || calls[1]["password"] != "abcdefghjkmnpqrs" ||
		calls[1]["app"] != "native" || calls[1]["code"] != "" {
		t.Fatalf("checker calls: %v", calls)
	}
}

// TestNativeReviewOrgPasswordRefusals checks locked and disabled read as a
// wrong password and a checker failure as temporary, never as a sign-in.
func TestNativeReviewOrgPasswordRefusals(t *testing.T) {
	for _, tc := range []struct {
		result string
		status int
		code   string
		http   int
	}{
		{"locked", http.StatusOK, "wrong_password", http.StatusUnprocessableEntity},
		{"disabled", http.StatusOK, "wrong_password", http.StatusUnprocessableEntity},
		{"ok", http.StatusServiceUnavailable, "temporary", http.StatusServiceUnavailable},
		{"maybe", http.StatusOK, "temporary", http.StatusServiceUnavailable},
	} {
		e, fc, _ := hookEnv(t, true)
		r := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), "reviewer@example.com", []string{"password"})
		fc.set(tc.result, tc.status)
		wantError(t, e.nativePassword(r.Flow, "abcdefghjkmnpqrs"), tc.http, tc.code)
	}
}

// TestNativeReviewOrgPasswordSwitchesToFixedCode checks "use a code instead"
// from the password step mails nothing and takes the fixed code.
func TestNativeReviewOrgPasswordSwitchesToFixedCode(t *testing.T) {
	e, fc, _ := hookEnv(t, true)
	r := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), "reviewer@example.com", []string{"password"})
	wantStep(t, r, "password")
	r = e.nativeRaw("/login/native/resend", map[string]string{"flow": r.Flow}, nil)
	wantStep(t, r, "code")
	wantStep(t, e.nativeCode(r.Flow, "123456"), "done")
	if e.mail.count() != 0 {
		t.Fatal("mail sent")
	}
	if calls := fc.callList(); len(calls) != 1 || calls[0]["code"] != "123456" {
		t.Fatalf("checker calls: %v", calls)
	}
}

// TestNativeReviewOrgCodeWithoutPasswordMethod checks an app that does not
// offer a password still gets the fixed code step.
func TestNativeReviewOrgCodeWithoutPasswordMethod(t *testing.T) {
	e, _, _ := hookEnv(t, true)
	r := e.nativeStart(e.z.newAuthRequest(nativeClient, nil, nil, ""), "reviewer@example.com")
	wantStep(t, r, "code")
	wantStep(t, e.nativeCode(r.Flow, "123456"), "done")
}

// TestNativeCustomerPasswordNotSentToChecker checks a customer's password goes
// to Zitadel only.
func TestNativeCustomerPasswordNotSentToChecker(t *testing.T) {
	e, fc, _ := hookEnv(t, true)
	e.z.user("customer@example.com").password = "Secret-123"
	r := e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), "customer@example.com", []string{"password"})
	wantStep(t, r, "password")
	wantStep(t, e.nativePassword(r.Flow, "Secret-123"), "done")
	if len(fc.callList()) != 0 {
		t.Fatal("a customer's password reached the review checker")
	}
}

// TestNativePasswordDisabledAccountNeutral checks a locked password account gets the usual neutral answer.
func TestNativePasswordDisabledAccountNeutral(t *testing.T) {
	e := nativeEnv(t, false)
	e.z.addUser("locked@example.com", "Secret-123", true).State = zitadel.UserStateLocked
	wantError(t, e.nativeStartMethods(e.z.newAuthRequest(nativeClient, nil, nil, ""), "locked@example.com", []string{"password"}),
		http.StatusForbidden, "unavailable")
}
