package zitadel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRetrieveIDPIntentAccessToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/idp_intents/i1" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"idpInformation":{"oauth":{"accessToken":"gho_abc","idToken":"x"},"idpId":"idp1","userId":"42","userName":"octo"},"addHumanUser":{"email":{"email":"o@example.com","isVerified":true}}}`))
	}))
	defer srv.Close()
	it, err := New(srv.URL).RetrieveIDPIntent(context.Background(), Instance{}, "i1", "tok")
	if err != nil {
		t.Fatal(err)
	}
	if it.AccessToken != "gho_abc" || it.IDPID != "idp1" || it.ExtID != "42" || it.Email != "o@example.com" {
		t.Fatalf("intent: %+v", it)
	}
}
