package web

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/velixio/idlogin/internal/config"
	"github.com/velixio/idlogin/internal/review"
	"github.com/velixio/idlogin/internal/store"
	"github.com/velixio/idlogin/internal/zitadel"
)

// handleLogin is where Zitadel sends the browser: /login?authRequest=V2_...
// It applies prompt / max_age, reuses a valid browser session when allowed,
// and otherwise shows the email-first page.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	b := brandOf(r)
	ctx := r.Context()
	ar := r.URL.Query().Get("authRequest")
	if !validAuthRequest(ar) {
		s.message(w, r, http.StatusBadRequest, "Nothing to sign in to",
			"Open the app you want to use and sign in from there.", "", "")
		return
	}
	if f := s.loadFlow(r, b, ar); f != nil {
		s.toStep(w, r, f) // reload or back button: resume
		return
	}
	req, err := s.api.GetAuthRequest(ctx, instance(b), ar)
	if err != nil {
		if zitadel.IsRejected(err) {
			s.expired(w, r, ar)
		} else {
			s.failure(w, r, err, "get auth request")
		}
		return
	}
	f := newFlow(ar)
	app, err := s.api.GetApplication(ctx, instance(b), req.ClientID)
	f.Consent, f.ClientID = req.HasPrompt(zitadel.PromptConsent), req.ClientID
	if err != nil {
		if f.Consent {
			s.failure(w, r, err, "get consent application")
			return
		}
		// Fail towards a fresh session: never hand the browser's SSO session
		// to an app we could not classify.
		s.log.Warn("app type lookup failed; treating as native", "client", req.ClientID, "error", err)
		f.Native = true
	}
	if app != nil {
		f.Native, f.AppName = app.Native, app.Name
	}
	if f.Consent && req.HasPrompt(zitadel.PromptNone) {
		cb, err := s.api.FailAuthRequest(ctx, instance(b), ar, zitadel.ErrorInteractionRequired, "consent requires interaction")
		if err != nil || !safeCallback(cb) {
			s.failure(w, r, err, "fail auth request")
			return
		}
		http.Redirect(w, r, cb, http.StatusSeeOther)
		return
	}
	f.Signup = req.HasPrompt(zitadel.PromptCreate)
	if hint := strings.TrimSpace(req.LoginHint); strings.Contains(hint, "@") {
		f.Email = strings.ToLower(hint)
	}

	interactive := !req.HasPrompt(zitadel.PromptLogin) && !req.HasPrompt(zitadel.PromptSelectAccount) && !f.Signup
	if interactive && f.Native && !req.HasPrompt(zitadel.PromptNone) {
		// A native app never takes the browser's session silently: its
		// redirect can be claimed by any program on the device. A sign-in
		// within NativeApprovalWindow can be handed over with one click.
		if e, ok := s.findSession(w, r, b, req); ok {
			if email, ok := s.approvable(ctx, b, e); ok {
				f.Step, f.SessionID, f.SessionTok, f.UserID, f.Email, f.Remember = stepApprove, e.ID, e.Token, e.UserID, email, e.Remember
				if f.Consent {
					f.Step = stepConsent
				}
				s.saveFlow(w, b, f)
				s.toStep(w, r, f)
				return
			}
		}
	}
	if req.HasPrompt(zitadel.PromptNone) || (interactive && !f.Native) {
		if !f.Native {
			if e, ok := s.findSession(w, r, b, req); ok {
				if f.Consent && !req.HasPrompt(zitadel.PromptNone) {
					user, err := s.api.GetUser(ctx, instance(b), e.UserID)
					if err != nil {
						s.failure(w, r, err, "get consent user")
						return
					}
					f.Step, f.SessionID, f.SessionTok, f.UserID, f.Email, f.Remember = stepConsent, e.ID, e.Token, e.UserID, user.Email(), e.Remember
					s.saveFlow(w, b, f)
					s.toStep(w, r, f)
					return
				}
				if cb, err := s.api.FinalizeAuthRequest(ctx, instance(b), ar, e.ID, e.Token); err == nil && safeCallback(cb) {
					if e.Remember {
						cb = withRememberMe(cb)
					}
					http.Redirect(w, r, cb, http.StatusSeeOther)
					return
				} else if err != nil {
					s.log.Info("session reuse failed", "error", err)
				}
			}
		}
		if req.HasPrompt(zitadel.PromptNone) {
			cb, err := s.api.FailAuthRequest(ctx, instance(b), ar, zitadel.ErrorLoginRequired, "no active session")
			if err != nil || !safeCallback(cb) {
				s.failure(w, r, err, "fail auth request")
				return
			}
			http.Redirect(w, r, cb, http.StatusSeeOther)
			return
		}
	}
	if f.Signup && !b.RegistrationEnabled {
		f.Signup = false
		s.saveFlow(w, b, f)
		s.render(w, r, http.StatusOK, "message", view{
			Title:       "Sign in to " + b.Name,
			Description: "New accounts can't be created here right now. If you already have an account, sign in with your email.",
			Link:        "/login/email" + query(ar), LinkLabel: "Continue to sign in",
		})
		return
	}
	s.saveFlow(w, b, f)
	s.render(w, r, http.StatusOK, "email", s.emailView(f, b))
}

func withRememberMe(cb string) string {
	u, err := url.Parse(cb)
	if err != nil || u.Query().Has("error") {
		return cb
	}
	q := u.Query()
	q.Set("remember_me", "1")
	u.RawQuery = q.Encode()
	return u.String()
}

// findSession returns the newest browser session that may answer req: not
// expired, really authenticated (a first factor, not just a user check),
// TOTP done if the user has TOTP, email verified, within max_age, and
// matching login_hint / hint_user_id. Dead sessions are dropped from the
// browser's list.
func (s *Server) findSession(w http.ResponseWriter, r *http.Request, b *config.Brand, req *zitadel.AuthRequest) (browserSession, bool) {
	ctx := r.Context()
	list := s.browserSessions(r, b)
	var keep []browserSession
	var found *browserSession
	for i := range list {
		e := list[i]
		sess, err := s.api.GetSession(ctx, instance(b), e.ID)
		if err != nil {
			if !zitadel.IsNotFound(err) {
				keep = append(keep, e) // outage: keep it, just don't use it now
			}
			continue
		}
		now := s.now()
		if sess.Expired(now) || sess.FirstFactorAt().IsZero() || sess.UserID() == "" {
			continue
		}
		keep = append(keep, e)
		if found != nil || !s.sessionFits(ctx, b, sess, req, now) {
			continue
		}
		found = &list[i]
	}
	if len(keep) != len(list) {
		s.saveBrowserSessions(w, b, keep)
	}
	if found == nil {
		return browserSession{}, false
	}
	return *found, true
}

func (s *Server) sessionFits(ctx context.Context, b *config.Brand, sess *zitadel.Session, req *zitadel.AuthRequest, now time.Time) bool {
	uid := sess.UserID()
	if req.HintUserID != "" && req.HintUserID != uid {
		return false
	}
	if req.MaxAge != nil && now.Sub(sess.AuthTime()) > req.MaxAge.Duration {
		return false
	}
	user, err := s.api.GetUser(ctx, instance(b), uid)
	if err != nil || !user.Usable() || !user.Human.Email.IsVerified {
		return false
	}
	if hint := strings.TrimSpace(req.LoginHint); hint != "" && !strings.EqualFold(hint, user.Email()) &&
		!slices.ContainsFunc(user.LoginNames, func(n string) bool { return strings.EqualFold(n, hint) }) {
		return false
	}
	if !sess.TOTPVerified() {
		methods, err := s.api.AuthMethods(ctx, instance(b), uid)
		if err != nil || slices.Contains(methods, zitadel.MethodTOTP) {
			return false
		}
	}
	return true
}

func (s *Server) handleEmailPage(w http.ResponseWriter, r *http.Request) {
	f, ok := s.pageFlow(w, r, stepEmail)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "email", s.emailView(f, brandOf(r)))
}

func normalizeEmail(raw string) (string, bool) {
	e := strings.ToLower(strings.TrimSpace(raw))
	if len(e) > 254 || strings.ContainsAny(e, " <>\"(),;:\\[]") {
		return "", false
	}
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e || !strings.Contains(e[strings.LastIndex(e, "@")+1:], ".") && !strings.HasSuffix(e, "@localhost") {
		return "", false
	}
	return e, true
}

func (s *Server) handleEmail(w http.ResponseWriter, r *http.Request) {
	f, ok := s.formFlow(w, r)
	if !ok {
		return
	}
	b := brandOf(r)
	ctx := r.Context()
	if f.Step != stepEmail {
		s.toStep(w, r, f)
		return
	}
	f.Remember = r.PostFormValue("remember") == "on"
	email, valid := normalizeEmail(r.PostFormValue("email"))
	f.Email = strings.TrimSpace(r.PostFormValue("email"))
	if !valid {
		v := s.emailView(f, b)
		v.Error = "Enter a valid email address."
		s.render(w, r, http.StatusOK, "email", v)
		return
	}
	f.Email = email
	if ok, err := s.store.Allow(ctx, s.limit(s.limits.LookupsPerIP, "lookup:ip:"+s.clientIP(r))); err != nil || !ok {
		v := s.emailView(f, b)
		v.Error = "Too many attempts. Try again in a few minutes."
		s.render(w, r, http.StatusTooManyRequests, "email", v)
		return
	}
	users, err := s.api.FindUsers(ctx, instance(b), email)
	if err != nil {
		s.failure(w, r, err, "find users")
		return
	}
	switch len(users) {
	case 0:
		if !b.RegistrationEnabled {
			s.unavailable(w, r, f)
			return
		}
		s.startCode(w, r, f, kindSignup, "", "email")
	case 1:
		u := users[0]
		if !u.Usable() {
			s.unavailable(w, r, f)
			return
		}
		f.UserID = u.UserID
		if s.isReviewUser(&u) {
			// Code-only, even if the account has a password; nothing is mailed.
			f.Review, f.CodeKind, f.Step = true, kindSignin, stepCode
			s.saveFlow(w, b, f)
			s.toStep(w, r, f)
			return
		}
		methods, err := s.api.AuthMethods(ctx, instance(b), u.UserID)
		if err != nil {
			s.failure(w, r, err, "auth methods")
			return
		}
		if slices.Contains(methods, zitadel.MethodPassword) {
			f.Step = stepPassword
			s.saveFlow(w, b, f)
			s.toStep(w, r, f)
			return
		}
		s.startCode(w, r, f, kindSignin, u.UserID, "email")
	default:
		// The same address on several accounts: we cannot tell which one.
		s.unavailable(w, r, f)
	}
}

func (s *Server) limit(l store.Limit, key string) store.Limit { l.Key = key; return l }

// errTooManyCodes / errSendFailed are user-facing send problems.
type sendProblem string

func (p sendProblem) Error() string { return string(p) }

const (
	errTooManyCodes = sendProblem("Too many codes were sent to this address in the last hour. Try again later.")
	errSendFailed   = sendProblem("We could not send the email. Try again in a moment.")
)

// Results of checkCode. The pages show them as they are; the JSON API maps them
// to error codes.
const (
	msgCodeFormat      = "Enter the 6-digit code from the email."
	msgTooManyAttempts = "Too many attempts. Try again in a few minutes."
	msgCodeWrong       = "That code is not right. Check the latest email and try again."
	msgCodeLocked      = "Too many wrong attempts for this code. Send a new code."
	msgCodeExpired     = "That code has expired. Send a new code."
	msgCodeGone        = "That code is no longer valid. Send a new code."

	msgCheckUnavailable = "We could not check the code. Try again in a moment."
)

func newCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

// sendCode issues a new code for f.Email (retiring older ones), counts it
// against the per-address and per-IP send limits, and emails it. With
// deliver=false the code is stored but never sent (reset for an unknown
// address), so the pages behave the same either way.
func (s *Server) sendCode(r *http.Request, f *flow, kind, userID string, deliver bool) error {
	code := newCode()
	if !deliver {
		code = randomToken(24) // unguessable, never sent
	}
	return s.issueCode(r, f, kind, userID, code, deliver)
}

// issueCode stores code for the address, under the send limits, and mails it
// when deliver is set.
func (s *Server) issueCode(r *http.Request, f *flow, kind, userID, code string, deliver bool) error {
	b := brandOf(r)
	ctx := r.Context()
	ok, err := s.store.Allow(ctx,
		s.limit(s.limits.SendsPerAddress, "send:addr:"+b.ID+":"+f.Email),
		s.limit(s.limits.SendsPerIP, "send:ip:"+s.clientIP(r)))
	if err != nil {
		return err
	}
	if !ok {
		return errTooManyCodes
	}
	id := randomToken(18)
	if err := s.store.PutCode(ctx, store.Code{
		ID: id, Brand: b.ID, Purpose: kind, Email: f.Email, UserID: userID,
		Hash: s.hashCode(id, code), ExpiresAt: s.now().Add(CodeTTL),
	}); err != nil {
		return err
	}
	f.CodeID, f.CodeKind = id, kind
	if !deliver {
		return nil
	}
	if err := s.mail.Send(ctx, codeMessage(b, kind, f.Email, code)); err != nil {
		s.log.Error("send code", "error", err)
		return errSendFailed
	}
	return nil
}

// startCode sends a code and moves to the code page; on a send problem it
// re-renders the page the user came from.
func (s *Server) startCode(w http.ResponseWriter, r *http.Request, f *flow, kind, userID, from string) {
	b := brandOf(r)
	if err := s.sendCode(r, f, kind, userID, true); err != nil {
		s.sendError(w, r, f, err, from)
		return
	}
	f.Step = stepCode
	s.saveFlow(w, b, f)
	s.toStep(w, r, f)
}

func (s *Server) sendError(w http.ResponseWriter, r *http.Request, f *flow, err error, page string) {
	msg, ok := err.(sendProblem)
	if !ok {
		s.failure(w, r, err, "send code")
		return
	}
	status := http.StatusOK
	if msg == errTooManyCodes {
		status = http.StatusTooManyRequests
	}
	b := brandOf(r)
	var v view
	switch page {
	case "email":
		v = s.emailView(f, b)
	case "password":
		v = s.passwordView(f)
	case "code":
		v = s.codeView(f)
	case "reset":
		v = s.resetView(f)
	case "reset_code":
		v = s.resetCodeView(r, f)
	}
	v.Error = string(msg)
	s.saveFlow(w, b, f)
	s.render(w, r, status, page, v)
}

func (s *Server) passwordView(f *flow) view {
	return view{Title: "Enter your password", Description: "Sign in with your password, or get a code by email.",
		CSRF: f.CSRF, AuthRequest: f.AuthRequest, Email: f.Email}
}

func (s *Server) handlePasswordPage(w http.ResponseWriter, r *http.Request) {
	f, ok := s.pageFlow(w, r, stepPassword)
	if !ok {
		return
	}
	v := s.passwordView(f)
	v.Description = "Sign in with your " + brandOf(r).Name + " password."
	s.render(w, r, http.StatusOK, "password", v)
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	f, ok := s.formFlow(w, r)
	if !ok {
		return
	}
	if f.Step != stepPassword {
		s.toStep(w, r, f)
		return
	}
	if r.PostFormValue("action") == "code" {
		s.startCode(w, r, f, kindSignin, f.UserID, "password")
		return
	}
	res, msg, err := s.checkPassword(r, f, r.PostFormValue("password"))
	if err != nil {
		s.failure(w, r, err, "password check")
		return
	}
	if msg != "" {
		status := http.StatusOK
		if msg == msgPasswordLimited {
			status = http.StatusTooManyRequests
		}
		v := s.passwordView(f)
		v.Error = msg
		s.render(w, r, status, "password", v)
		return
	}
	s.complete(w, r, f, res)
}

// Results of checkPassword. The pages show them as they are; the JSON API maps
// them to error codes.
const (
	msgPasswordEmpty   = "Enter your password."
	msgPasswordLimited = "Too many attempts. Try again in a few minutes, or get a code by email."
	msgPasswordWrong   = "That password is not right."
)

// checkPassword spends one password attempt for the flow's user, under the
// per-account and per-IP limits, and returns the new Zitadel session. It
// returns the message to show instead when the password is missing, limited
// or wrong; err is set only for provider failures.
func (s *Server) checkPassword(r *http.Request, f *flow, password string) (*zitadel.SessionResult, string, error) {
	b := brandOf(r)
	ctx := r.Context()
	if password == "" || len(password) > 512 {
		return nil, msgPasswordEmpty, nil
	}
	if ok, err := s.store.Allow(ctx,
		s.limit(s.limits.PasswordPerAccount, "pw:user:"+b.ID+":"+f.UserID),
		s.limit(s.limits.PasswordPerIP, "pw:ip:"+s.clientIP(r))); err != nil || !ok {
		return nil, msgPasswordLimited, nil
	}
	res, err := s.api.CreateSession(ctx, instance(b), zitadel.Checks{UserID: f.UserID, Password: password}, s.lifetime(f))
	if err != nil {
		if zitadel.IsRejected(err) {
			return nil, msgPasswordWrong, nil
		}
		return nil, "", err
	}
	return res, "", nil
}

func (s *Server) lifetime(f *flow) time.Duration {
	if f.Remember {
		return SessionLifetimeRemember
	}
	return SessionLifetime
}

func (s *Server) codeView(f *flow) view {
	v := view{Title: "Check your email", CSRF: f.CSRF, AuthRequest: f.AuthRequest, Email: f.Email,
		CodeKind: f.CodeKind, CodeMinutes: int(CodeTTL / time.Minute)}
	v.Description = fmt.Sprintf("We sent a 6-digit code to %s. It works once and expires in %d minutes.", f.Email, v.CodeMinutes)
	switch f.CodeKind {
	case kindSignup:
		v.Description += " Entering it creates your account."
	case kindVerify:
		v.Title = "Verify your email"
		v.Description = fmt.Sprintf("Confirm your email address to continue. We sent a 6-digit code to %s. It expires in %d minutes.", f.Email, v.CodeMinutes)
	}
	return v
}

func (s *Server) handleCodePage(w http.ResponseWriter, r *http.Request) {
	f, ok := s.pageFlow(w, r, stepCode)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "code", s.codeView(f))
}

func validCodeFormat(c string) bool {
	if len(c) != CodeDigits {
		return false
	}
	for _, ch := range c {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return true
}

// checkCode spends one attempt on the flow's code. It returns the message to
// show, or "" when the code was right.
func (s *Server) checkCode(r *http.Request, f *flow, code, app string) (string, *store.Code, error) {
	b := brandOf(r)
	ctx := r.Context()
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if !validCodeFormat(code) {
		return msgCodeFormat, nil, nil
	}
	if ok, err := s.store.Allow(ctx, s.limit(s.limits.CodeChecksPerIP, "code:ip:"+s.clientIP(r))); err != nil || !ok {
		return msgTooManyAttempts, nil, err
	}
	if f.Review {
		if f.CodeKind != kindSignin {
			return msgCodeWrong, nil, nil
		}
		return s.checkReviewCode(r, f, code, app), nil, nil
	}
	want := s.hashCode(f.CodeID, code)
	res, c, err := s.store.CheckCode(ctx, f.CodeID, func(stored []byte) bool { return ctEqual(string(stored), string(want)) }, CodeMaxAttempts)
	if err != nil {
		return "", nil, err
	}
	switch res {
	case store.CodeOK:
		if c.Brand != b.ID || c.Purpose != f.CodeKind || c.Email != f.Email {
			return msgCodeWrong, nil, nil
		}
		return "", c, nil
	case store.CodeWrong:
		return msgCodeWrong, nil, nil
	case store.CodeLocked:
		return msgCodeLocked, nil, nil
	case store.CodeExpired:
		return msgCodeExpired, nil, nil
	}
	return msgCodeGone, nil, nil
}

// isReviewUser reports whether u belongs to the configured review organization.
func (s *Server) isReviewUser(u *zitadel.User) bool {
	return s.review != nil && s.reviewOrg != "" && u.Details.ResourceOwner == s.reviewOrg
}

// checkReviewCode asks the external checker whether code (already format
// checked and rate limited) is right for the flow's user. It returns "" for a
// right code. Anything but a clear answer fails closed; the code is never logged.
func (s *Server) checkReviewCode(r *http.Request, f *flow, code, app string) string {
	if s.review == nil || f.UserID == "" {
		return msgCheckUnavailable
	}
	res, err := s.review.Check(r.Context(), f.UserID, code, app)
	if err != nil {
		s.log.Error("review code check", "error", err)
		return msgCheckUnavailable
	}
	if res == review.ResultOK {
		return ""
	}
	return msgCodeWrong // wrong, locked and disabled look the same
}

// checkReviewPassword is checkPassword for a review organization user: the
// same limits, then vssaas checks the password (counted with the code's
// lockout) and a session is made as for a right code. Wrong, locked and
// disabled look the same; the password is never logged.
func (s *Server) checkReviewPassword(r *http.Request, f *flow, password string) (*zitadel.SessionResult, string, error) {
	b := brandOf(r)
	ctx := r.Context()
	if password == "" || len(password) > 512 {
		return nil, msgPasswordEmpty, nil
	}
	if ok, err := s.store.Allow(ctx,
		s.limit(s.limits.PasswordPerAccount, "pw:user:"+b.ID+":"+f.UserID),
		s.limit(s.limits.PasswordPerIP, "pw:ip:"+s.clientIP(r))); err != nil || !ok {
		return nil, msgPasswordLimited, nil
	}
	if s.review == nil || f.UserID == "" {
		return nil, msgCheckUnavailable, nil
	}
	app := "web"
	if f.Native {
		app = "native"
	}
	verdict, err := s.review.CheckPassword(ctx, f.UserID, password, app)
	if err != nil {
		s.log.Error("review password check", "error", err)
		return nil, msgCheckUnavailable, nil
	}
	if verdict != review.ResultOK {
		return nil, msgPasswordWrong, nil
	}
	res, err := s.codeSession(ctx, b, f.UserID, s.lifetime(f))
	if err != nil {
		if zitadel.IsRejected(err) {
			return nil, "", errUnavailable
		}
		return nil, "", err
	}
	return res, "", nil
}

func (s *Server) handleCode(w http.ResponseWriter, r *http.Request) {
	f, ok := s.formFlow(w, r)
	if !ok {
		return
	}
	b := brandOf(r)
	ctx := r.Context()
	if f.Step != stepCode {
		s.toStep(w, r, f)
		return
	}
	if r.PostFormValue("action") == "resend" {
		if f.Review {
			// Nothing to send: the reviewer's code is fixed.
			v := s.codeView(f)
			v.Info = "A new code is on its way."
			s.render(w, r, http.StatusOK, "code", v)
			return
		}
		if err := s.sendCode(r, f, f.CodeKind, f.UserID, true); err != nil {
			s.sendError(w, r, f, err, "code")
			return
		}
		s.saveFlow(w, b, f)
		v := s.codeView(f)
		v.Info = "A new code is on its way."
		s.render(w, r, http.StatusOK, "code", v)
		return
	}
	msg, _, err := s.checkCode(r, f, r.PostFormValue("code"), "web")
	if err != nil {
		s.failure(w, r, err, "check code")
		return
	}
	if msg != "" {
		v := s.codeView(f)
		v.Error = msg
		s.render(w, r, http.StatusOK, "code", v)
		return
	}
	f.EmailProven = true
	f.CodeID = ""
	f.OfferPW = false
	switch f.CodeKind {
	case kindVerify:
		// First factor (and TOTP) already done; the session is in the flow.
		s.complete(w, r, f, &zitadel.SessionResult{SessionID: f.SessionID, SessionToken: f.SessionTok})
		return
	case kindSignup:
		uid, done := s.signupUser(w, r, f)
		if !done {
			return
		}
		f.UserID = uid
		f.OfferPW = true // a new account has no password
	case kindSignin:
		f.OfferPW = s.wantsPasswordOffer(r, f)
	}
	res, err := s.codeSession(ctx, b, f.UserID, s.lifetime(f))
	if err != nil {
		if zitadel.IsRejected(err) {
			s.unavailable(w, r, f)
			return
		}
		s.failure(w, r, err, "code session")
		return
	}
	s.complete(w, r, f, res)
}

// wantsPasswordOffer reports whether a user who just signed in by code and
// has no password should be offered one. Review users never are; a failed
// lookup just skips the offer.
func (s *Server) wantsPasswordOffer(r *http.Request, f *flow) bool {
	if f.Review || f.AuthRequest == "" || f.UserID == "" {
		return false
	}
	methods, err := s.api.AuthMethods(r.Context(), instance(brandOf(r)), f.UserID)
	return err == nil && !slices.Contains(methods, zitadel.MethodPassword)
}

// codeSession creates a Zitadel session for a user who has just proven
// their email with our code. Zitadel needs a verified factor for that: the
// user gets the email-code factor, and the session's OTP-email challenge is
// requested with returnCode and answered right away (nothing is mailed by
// Zitadel; our own code was the real check).
func (s *Server) codeSession(ctx context.Context, b *config.Brand, userID string, lifetime time.Duration) (*zitadel.SessionResult, error) {
	in := instance(b)
	if err := s.api.AddOTPEmail(ctx, in, userID); err != nil {
		return nil, err
	}
	res, err := s.api.CreateSession(ctx, in, zitadel.Checks{UserID: userID, OTPEmailCode: true}, lifetime)
	if err != nil {
		return nil, err
	}
	if res.OTPEmailCode == "" {
		return nil, fmt.Errorf("zitadel returned no email OTP challenge")
	}
	return s.api.SetSession(ctx, in, res.SessionID, res.SessionToken, zitadel.Checks{OTPEmail: res.OTPEmailCode})
}

// signupUser creates the account after the sign-up code succeeded: email
// verified, no password. If the address got an account in the meantime, that
// account is used (the code proved ownership of the address).
func (s *Server) signupUser(w http.ResponseWriter, r *http.Request, f *flow) (string, bool) {
	uid, err := s.ensureSignupUser(r.Context(), brandOf(r), f)
	if err != nil {
		if errors.Is(err, errUnavailable) {
			s.unavailable(w, r, f)
		} else {
			s.stepFailure(w, r, err)
		}
		return "", false
	}
	return uid, true
}

// errUnavailable means the neutral "cannot use this address" answer applies.
var errUnavailable = errors.New("unavailable")

// stepError is a provider failure and the operation that hit it, for logs.
type stepError struct {
	what string
	err  error
}

// Error names the failed step and its cause.
func (e *stepError) Error() string { return e.what + ": " + e.err.Error() }

// Unwrap returns the underlying error.
func (e *stepError) Unwrap() error { return e.err }

// stepFailure renders a login failure, labelled with the step that failed when known.
func (s *Server) stepFailure(w http.ResponseWriter, r *http.Request, err error) {
	var se *stepError
	if errors.As(err, &se) {
		s.failure(w, r, se.err, se.what)
		return
	}
	s.failure(w, r, err, "login step")
}

// ensureSignupUser returns the account for a proven sign-up address, creating
// it when needed.
func (s *Server) ensureSignupUser(ctx context.Context, b *config.Brand, f *flow) (string, error) {
	users, err := s.api.FindUsers(ctx, instance(b), f.Email)
	if err != nil {
		return "", &stepError{"find users", err}
	}
	if len(users) == 1 {
		if !users[0].Usable() {
			return "", errUnavailable
		}
		return users[0].UserID, nil
	}
	if len(users) > 1 || !b.RegistrationEnabled {
		return "", errUnavailable
	}
	local := f.Email[:strings.LastIndex(f.Email, "@")]
	if len(local) > 200 {
		local = local[:200]
	}
	uid, err := s.api.CreateHuman(ctx, instance(b), zitadel.NewHuman{
		OrgID: b.OrgID, Username: f.Email, GivenName: local, FamilyName: local, DisplayName: local,
		Email: f.Email, EmailVerified: true,
	})
	if zitadel.IsAlreadyExists(err) {
		if users, err2 := s.api.FindUsers(ctx, instance(b), f.Email); err2 == nil && len(users) == 1 && users[0].Usable() {
			return users[0].UserID, nil
		}
	}
	if err != nil {
		return "", &stepError{"create user", err}
	}
	s.log.Info("account created", "brand", b.ID, "user", uid)
	return uid, nil
}

func (s *Server) handleTOTPPage(w http.ResponseWriter, r *http.Request) {
	f, ok := s.pageFlow(w, r, stepTOTP)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "totp", s.totpView(f))
}

func (s *Server) totpView(f *flow) view {
	return view{Title: "Two-step verification", Description: "Enter the current code from your authenticator app.",
		CSRF: f.CSRF, AuthRequest: f.AuthRequest}
}

func (s *Server) handleTOTP(w http.ResponseWriter, r *http.Request) {
	f, ok := s.formFlow(w, r)
	if !ok {
		return
	}
	b := brandOf(r)
	ctx := r.Context()
	if f.Step != stepTOTP {
		s.toStep(w, r, f)
		return
	}
	render := func(status int, msg string) {
		v := s.totpView(f)
		v.Error = msg
		s.render(w, r, status, "totp", v)
	}
	code := strings.ReplaceAll(strings.TrimSpace(r.PostFormValue("otp")), " ", "")
	if !validCodeFormat(code) {
		render(http.StatusOK, "Enter the 6-digit code from your authenticator app.")
		return
	}
	if ok, err := s.store.Allow(ctx, s.limit(s.limits.TOTPPerAccount, "totp:user:"+b.ID+":"+f.UserID)); err != nil || !ok {
		render(http.StatusTooManyRequests, "Too many attempts. Try again in a few minutes.")
		return
	}
	res, err := s.api.SetSession(ctx, instance(b), f.SessionID, f.SessionTok, zitadel.Checks{TOTP: code})
	if err != nil {
		if zitadel.IsRejected(err) {
			render(http.StatusOK, "That code is not right. Try the current code.")
			return
		}
		s.failure(w, r, err, "totp check")
		return
	}
	f.TOTPFor = totpKey(f.UserID, f.SessionID)
	s.complete(w, r, f, res)
}

// handleRestart is "Use a different email": back to the first step of the
// flow, keeping the auth request.
func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	f, ok := s.formFlow(w, r)
	if !ok {
		return
	}
	n := newFlow(f.AuthRequest)
	n.CSRF, n.Remember, n.Native, n.Return = f.CSRF, f.Remember, f.Native, f.Return
	n.Consent, n.ClientID, n.AppName = f.Consent, f.ClientID, f.AppName
	if r.PostFormValue("to") == stepReset || f.AuthRequest == "" {
		n.Step = stepReset
	}
	s.saveFlow(w, brandOf(r), n)
	s.toStep(w, r, n)
}

// secondFactors checks what a first factor still needs and returns the step to
// show next, or "" when the sign-in may finish.
func (s *Server) secondFactors(r *http.Request, f *flow, res *zitadel.SessionResult) (string, error) {
	b := brandOf(r)
	ctx := r.Context()
	in := instance(b)
	f.SessionID, f.SessionTok = res.SessionID, res.SessionToken
	if !f.totpDone() {
		methods, err := s.api.AuthMethods(ctx, in, f.UserID)
		if err != nil {
			return "", &stepError{"auth methods", err}
		}
		if slices.Contains(methods, zitadel.MethodTOTP) {
			return stepTOTP, nil
		}
		f.TOTPFor = totpKey(f.UserID, f.SessionID)
	}
	user, err := s.api.GetUser(ctx, in, f.UserID)
	if err != nil {
		return "", &stepError{"get user", err}
	}
	if !user.Usable() {
		return "", errUnavailable
	}
	if !user.Human.Email.IsVerified {
		email := strings.ToLower(user.Email())
		if f.EmailProven && email == f.Email {
			if err := s.api.MarkEmailVerified(ctx, in, f.UserID, user.Email()); err != nil {
				return "", &stepError{"verify email", err}
			}
		} else {
			f.Email = email
			f.EmailProven = false
			if err := s.sendCode(r, f, kindVerify, f.UserID, true); err != nil {
				return "", err
			}
			return stepCode, nil
		}
	}
	return "", nil
}

// complete runs after a first factor succeeded: TOTP if the user has it,
// email verification if the address is unverified, then finalises the auth
// request (or, for a standalone reset, returns to the product).
func (s *Server) complete(w http.ResponseWriter, r *http.Request, f *flow, res *zitadel.SessionResult) {
	b := brandOf(r)
	ctx := r.Context()
	in := instance(b)
	next, err := s.secondFactors(r, f, res)
	if err != nil {
		if errors.Is(err, errUnavailable) {
			s.unavailable(w, r, f)
		} else if _, sending := err.(sendProblem); sending {
			s.sendError(w, r, f, err, "email")
		} else {
			s.stepFailure(w, r, err)
		}
		return
	}
	if next == "" && f.OfferPW && f.AuthRequest != "" && !f.Review {
		next = stepSetPassword
	}
	if next != "" {
		f.Step = next
		s.saveFlow(w, b, f)
		s.toStep(w, r, f)
		return
	}
	entry := browserSession{ID: f.SessionID, Token: f.SessionTok, UserID: f.UserID, Remember: f.Remember}
	if f.AuthRequest == "" {
		// Standalone password reset: the browser is now signed in.
		s.rememberSession(w, r, b, entry)
		s.dropFlow(w, b, f)
		if f.Return != "" && b.AllowedReturn(f.Return) {
			http.Redirect(w, r, f.Return, http.StatusSeeOther)
			return
		}
		s.message(w, r, http.StatusOK, "Password changed", "Your new password is set. You can close this page.", "", "")
		return
	}
	req, err := s.api.GetAuthRequest(ctx, in, f.AuthRequest)
	if err != nil {
		s.failure(w, r, err, "get auth request")
		return
	}
	if req.HasPrompt(zitadel.PromptConsent) {
		if f.ClientID != req.ClientID || f.AppName == "" {
			app, err := s.api.GetApplication(ctx, in, req.ClientID)
			if err != nil {
				s.failure(w, r, err, "get consent application")
				return
			}
			f.ClientID, f.AppName, f.Native = req.ClientID, app.Name, app.Native
		}
		f.Consent, f.Step = true, stepConsent
		s.saveFlow(w, b, f)
		s.toStep(w, r, f)
		return
	}
	s.finishAuthRequest(w, r, f)
}

func (s *Server) finishAuthRequest(w http.ResponseWriter, r *http.Request, f *flow) {
	b := brandOf(r)
	entry := browserSession{ID: f.SessionID, Token: f.SessionTok, UserID: f.UserID, Remember: f.Remember}
	cb, err := s.api.FinalizeAuthRequest(r.Context(), instance(b), f.AuthRequest, f.SessionID, f.SessionTok)
	if err != nil || !safeCallback(cb) {
		if err != nil && zitadel.IsRejected(err) {
			s.dropFlow(w, b, f)
			s.expired(w, r, f.AuthRequest)
			return
		}
		s.failure(w, r, err, "finalize auth request")
		return
	}
	if !f.Native {
		s.rememberSession(w, r, b, entry)
	}
	if f.Remember {
		cb = withRememberMe(cb)
	}
	s.dropFlow(w, b, f)
	http.Redirect(w, r, cb, http.StatusSeeOther)
}
