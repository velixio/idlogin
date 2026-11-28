package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	githubAPI         = "https://api.github.com"
	githubTimeout     = 5 * time.Second
	githubMaxResponse = 64 << 10
)

// githubEmailVerified asks GitHub whether the signed-in account has email as
// a verified address. Zitadel's GitHub provider reports every email as
// verified, so the answer from the provider's own API is the only proof. Any
// failure counts as not verified. The token is never logged.
func (s *Server) githubEmailVerified(ctx context.Context, token, email string) bool {
	if token == "" || email == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, githubTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.githubAPI+"/user/emails", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		s.log.Warn("github email check", "error", "request failed")
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		s.log.Warn("github email check", "status", resp.StatusCode)
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, githubMaxResponse+1))
	if err != nil || len(raw) > githubMaxResponse {
		return false
	}
	var list []struct {
		Email    string `json:"email"`
		Verified bool   `json:"verified"`
	}
	if json.Unmarshal(raw, &list) != nil {
		return false
	}
	for _, e := range list {
		if e.Verified && strings.EqualFold(e.Email, email) {
			return true
		}
	}
	return false
}
