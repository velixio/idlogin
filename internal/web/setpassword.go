package web

import (
	"net/http"

	"github.com/velixio/idlogin/internal/zitadel"
)

// The set-password step is optional and only reached from complete(), right
// after an email-code sign-in or sign-up of a user without a password (and
// after TOTP, if any). The Zitadel session is already in the flow; both
// answers continue through complete() as if the step had not existed.

func (s *Server) setPasswordView(r *http.Request, f *flow) view {
	v := view{Title: "Choose a password for next time",
		Description: "Optional. With a password you sign in without waiting for an email code.",
		CSRF:        f.CSRF, AuthRequest: f.AuthRequest, Email: f.Email}
	if pc, err := s.api.PasswordComplexity(r.Context(), instance(brandOf(r))); err == nil {
		v.PasswordHint = pc.Describe()
	}
	return v
}

func (s *Server) handleSetPasswordPage(w http.ResponseWriter, r *http.Request) {
	f, ok := s.pageFlow(w, r, stepSetPassword)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "set_password", s.setPasswordView(r, f))
}

func (s *Server) handleSetPassword(w http.ResponseWriter, r *http.Request) {
	f, ok := s.formFlow(w, r)
	if !ok {
		return
	}
	b := brandOf(r)
	ctx := r.Context()
	in := instance(b)
	if f.Step != stepSetPassword || !f.OfferPW || f.Review || f.UserID == "" || f.SessionID == "" {
		s.toStep(w, r, f)
		return
	}
	res := &zitadel.SessionResult{SessionID: f.SessionID, SessionToken: f.SessionTok}
	f.OfferPW, f.Step = false, stepEmail
	if r.PostFormValue("action") != "save" {
		s.complete(w, r, f, res)
		return
	}
	retry := func(status int, msg string) {
		f.OfferPW, f.Step = true, stepSetPassword
		v := s.setPasswordView(r, f)
		v.Error = msg
		s.render(w, r, status, "set_password", v)
	}
	password, confirm := r.PostFormValue("password"), r.PostFormValue("password_confirm")
	if password == "" || len(password) > 512 {
		retry(http.StatusOK, "Enter a password, or choose Not now.")
		return
	}
	if password != confirm {
		retry(http.StatusOK, "The passwords do not match.")
		return
	}
	pc, err := s.api.PasswordComplexity(ctx, in)
	if err == nil {
		if problem := pc.Check(password); problem != "" {
			retry(http.StatusOK, problem)
			return
		}
	}
	// Same as a reset: a code returned by Zitadel, so nothing is mailed.
	zcode, err := s.api.PasswordResetCode(ctx, in, f.UserID)
	if err == nil {
		err = s.api.SetPassword(ctx, in, f.UserID, zcode, password)
	}
	if err != nil {
		if zitadel.IsRejected(err) {
			retry(http.StatusOK, "That password can't be used. "+pc.Describe())
			return
		}
		s.failure(w, r, err, "set password")
		return
	}
	s.log.Info("password set after code sign-in", "brand", b.ID, "user", f.UserID)
	s.complete(w, r, f, res)
}
