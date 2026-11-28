package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeBrands(t *testing.T, body string) string {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pat"), []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "brands.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const brandsJSON = `{"brands":[{"id":"example","name":"Example","hosts":["ID.example.test"],
 "public_origin":"https://id.example.test","zitadel_host":"id.example.test","mail_from":"Example <no-reply@example.test>",
 "login_client_pat_file":"pat","return_urls":["https://app.example.test/","https://www.example.test/account"],
 "registration_enabled":true,"idps":[{"key":"google","id":"123"},{"key":"github","id":""}]}]}`

func TestLoadBrands(t *testing.T) {
	bs, err := LoadBrands(writeBrands(t, brandsJSON))
	if err != nil {
		t.Fatal(err)
	}
	b := bs.ByHost["id.example.test"]
	if b == nil || b.Token != "tok" || !b.Secure || b.Logo != nil {
		t.Fatalf("brand: %+v", b)
	}
	if len(b.EnabledIDPs()) != 1 || b.EnabledIDPs()[0].Label != "Google" {
		t.Fatalf("idps: %+v", b.EnabledIDPs())
	}
	if _, ok := b.IDP("github"); ok {
		t.Fatal("github without id enabled")
	}
}

func TestAllowedReturn(t *testing.T) {
	bs, err := LoadBrands(writeBrands(t, brandsJSON))
	if err != nil {
		t.Fatal(err)
	}
	b := bs.All[0]
	for raw, want := range map[string]bool{
		"https://app.example.test/":                     true,
		"https://app.example.test/settings?tab=pw":      true,
		"https://www.example.test/account":              true,
		"https://www.example.test/account/security":     true,
		"https://www.example.test/accounts":             false,
		"https://www.example.test/":                     false,
		"http://app.example.test/":                      false,
		"https://app.example.test.evil.test/":           false,
		"https://evil.test/?x=https://app.example.test": false,
		"https://user@app.example.test/":                false,
		"//app.example.test/":                           false,
		"/relative":                                     false,
		"javascript:alert(1)":                           false,
		"https://app.example.test\\@evil.test/":         false,
		"https://www.example.test/account/../admin":     false,
		"https://www.example.test/account/%2e%2e/admin": false,
		"https://app.example.test:444/":                 false,
		"":                                              false,
	} {
		if got := b.AllowedReturn(raw); got != want {
			t.Errorf("AllowedReturn(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestFromEnvValidation(t *testing.T) {
	env := map[string]string{}
	if _, err := FromEnv(func(k string) string { return env[k] }); err == nil {
		t.Fatal("empty env accepted")
	}
	env = map[string]string{
		"LOGIN_COOKIE_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "LOGIN_DATABASE_URL": "postgres://x",
		"LOGIN_BRANDS_FILE": "/b.json", "LOGIN_MAIL_DIR": "/tmp/m",
	}
	c, err := FromEnv(func(k string) string { return env[k] })
	if err != nil || c.Addr != "127.0.0.1:8091" || c.Mailer != "log" {
		t.Fatalf("%v %+v", err, c)
	}
	// The retired loopback action listener must fail loudly, not be ignored.
	env["LOGIN_ACTIONS_ADDR"] = "127.0.0.2:8092"
	if _, err := FromEnv(func(k string) string { return env[k] }); err == nil || !strings.Contains(err.Error(), "LOGIN_ACTIONS_ADDR is no longer used") {
		t.Fatalf("LOGIN_ACTIONS_ADDR accepted: %v", err)
	}
}

func TestBrandLogoAndSubjects(t *testing.T) {
	body := func(extra string) string {
		return `{"brands":[{"id":"example","name":"Example","hosts":["id.example.test"],"public_origin":"https://id.example.test",
 "zitadel_host":"id.example.test","mail_from":"Example <no-reply@example.test>","login_client_pat_file":"pat"` + extra + `}]}`
	}
	p := writeBrands(t, body(`,"logo_file":"logo.svg","mail_subjects":{"reset":"{name} password reset"}`))
	if err := os.WriteFile(filepath.Join(filepath.Dir(p), "logo.svg"), []byte("<svg/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	bs, err := LoadBrands(p)
	if err != nil {
		t.Fatal(err)
	}
	b := bs.All[0]
	if string(b.Logo) != "<svg/>" || b.LogoType != "image/svg+xml" || len(b.LogoVersion) != 12 {
		t.Fatalf("logo: %q %q %q", b.Logo, b.LogoType, b.LogoVersion)
	}
	if got := b.MailSubject("reset", "x"); got != "Example password reset" {
		t.Fatalf("subject %q", got)
	}
	if got := b.MailSubject("signin", "Your {name} code"); got != "Your Example code" {
		t.Fatalf("default subject %q", got)
	}
	for _, bad := range []string{`,"logo_file":"missing.svg"`, `,"logo_file":"logo.gif"`, `,"mail_subjects":{"other":"x"}`, `,"mail_subjects":{"reset":""}`, `,"logo":"x.svg"`} {
		if _, err := LoadBrands(writeBrands(t, body(bad))); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// TestReviewLoginsValidated checks that bad review login files are rejected.
func TestReviewLoginsValidated(t *testing.T) {
	load := func(t *testing.T, clients []string, file string) (*Brands, error) {
		t.Helper()
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "pat"), []byte("token"), 0o600)
		_ = os.WriteFile(filepath.Join(dir, "review.json"), []byte(file), 0o600)
		raw, _ := json.Marshal(map[string]any{"brands": []any{map[string]any{
			"id": "a", "name": "A", "hosts": []string{"a.test"}, "public_origin": "https://a.test",
			"zitadel_host": "z.test", "mail_from": "A <a@a.test>", "login_client_pat_file": "pat",
			"native_api_clients": clients, "native_review_logins_file": "review.json",
		}}})
		_ = os.WriteFile(filepath.Join(dir, "brands.json"), raw, 0o600)
		return LoadBrands(filepath.Join(dir, "brands.json"))
	}
	b, err := load(t, []string{"app"}, `[{"email":"R@A.test","code":"123456"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if b.ByHost["a.test"].ReviewLogins["r@a.test"] != "123456" {
		t.Fatalf("logins: %v", b.ByHost["a.test"].ReviewLogins)
	}
	for name, c := range map[string]struct {
		clients []string
		file    string
	}{
		"no clients": {nil, `[{"email":"r@a.test","code":"123456"}]`},
		"bad json":   {[]string{"app"}, `secret-code`},
		"short code": {[]string{"app"}, `[{"email":"r@a.test","code":"123"}]`},
		"no email":   {[]string{"app"}, `[{"email":"nope","code":"123456"}]`},
	} {
		_, err := load(t, c.clients, c.file)
		if err == nil {
			t.Errorf("%s: loaded", name)
		} else if strings.Contains(err.Error(), "secret-code") {
			t.Errorf("%s: error quotes the file: %v", name, err)
		}
	}
}

func reviewEnv(t *testing.T, extra map[string]string) func(string) string {
	t.Helper()
	env := map[string]string{
		"LOGIN_COOKIE_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "LOGIN_DATABASE_URL": "postgres://x",
		"LOGIN_BRANDS_FILE": "/b.json", "LOGIN_MAIL_DIR": "/tmp/m",
	}
	for k, v := range extra {
		env[k] = v
	}
	return func(k string) string { return env[k] }
}

func writeKey(t *testing.T, n int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, make([]byte, n), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReviewConfigAllOrNone(t *testing.T) {
	key := writeKey(t, 48)
	all := map[string]string{"LOGIN_REVIEW_ORG_ID": "org1", "LOGIN_REVIEW_CHECK_URL": "https://api.example/x", "LOGIN_REVIEW_CHECK_KEY_FILE": key}
	c, err := FromEnv(reviewEnv(t, all))
	if err != nil || c.ReviewOrgID != "org1" || len(c.ReviewCheckKey) != 48 {
		t.Fatalf("all three: %v %+v", err, c)
	}
	c, err = FromEnv(reviewEnv(t, nil))
	if err != nil || c.ReviewOrgID != "" || c.ReviewCheckKey != nil {
		t.Fatalf("none: %v", err)
	}
	for k := range all {
		one := map[string]string{k: all[k]}
		if _, err := FromEnv(reviewEnv(t, one)); err == nil {
			t.Fatalf("only %s accepted", k)
		}
		two := map[string]string{}
		for j, v := range all {
			if j != k {
				two[j] = v
			}
		}
		if _, err := FromEnv(reviewEnv(t, two)); err == nil {
			t.Fatalf("without %s accepted", k)
		}
	}
}

func TestReviewCheckURLScheme(t *testing.T) {
	key := writeKey(t, 48)
	for u, ok := range map[string]bool{
		"http://10.0.0.5/x": false, "http://127.0.0.1:8080/x": true, "https://api.example/x": true,
		"http://localhost:8080/x": true, "ftp://127.0.0.1/x": false, "https:///x": false,
	} {
		_, err := FromEnv(reviewEnv(t, map[string]string{"LOGIN_REVIEW_ORG_ID": "o", "LOGIN_REVIEW_CHECK_URL": u, "LOGIN_REVIEW_CHECK_KEY_FILE": key}))
		if (err == nil) != ok {
			t.Fatalf("%s: ok=%v err=%v", u, ok, err)
		}
	}
}

func TestReviewKeyFileValidated(t *testing.T) {
	for name, path := range map[string]string{"short": writeKey(t, 31), "missing": "/nonexistent/key"} {
		_, err := FromEnv(reviewEnv(t, map[string]string{"LOGIN_REVIEW_ORG_ID": "o", "LOGIN_REVIEW_CHECK_URL": "https://api.example/x", "LOGIN_REVIEW_CHECK_KEY_FILE": path}))
		if err == nil {
			t.Fatalf("%s key accepted", name)
		}
	}
}

func TestIDPsFor(t *testing.T) {
	body := strings.Replace(brandsJSON, `{"key":"github","id":""}`,
		`{"key":"github","id":"456","exclude_clients":["ios-1"]},{"key":"apple","id":"789","exclude_clients":["ios-1","ios-2"]}`, 1)
	bs, err := LoadBrands(writeBrands(t, body))
	if err != nil {
		t.Fatal(err)
	}
	b := bs.All[0]
	keys := func(client string) string {
		var k []string
		for _, p := range b.IDPsFor(client) {
			k = append(k, p.Key)
		}
		return strings.Join(k, ",")
	}
	for client, want := range map[string]string{"": "google,github,apple", "web": "google,github,apple", "ios-1": "google", "ios-2": "google,github"} {
		if got := keys(client); got != want {
			t.Errorf("IDPsFor(%q) = %q, want %q", client, got, want)
		}
	}
	if _, ok := b.IDPFor("github", "ios-1"); ok {
		t.Error("excluded client got github")
	}
	if _, ok := b.IDPFor("github", "web"); !ok {
		t.Error("other client lost github")
	}
	if _, ok := b.IDPFor("github", ""); !ok {
		t.Error("no auth request lost github")
	}
}

func TestIDPEmailCheck(t *testing.T) {
	for check, ok := range map[string]bool{"": true, "github": true, "gitlab": false} {
		body := strings.Replace(brandsJSON, `{"key":"github","id":""}`, `{"key":"github","id":"456","email_check":"`+check+`"}`, 1)
		_, err := LoadBrands(writeBrands(t, body))
		if (err == nil) != ok {
			t.Errorf("email_check %q: err = %v, want ok=%v", check, err, ok)
		}
	}
}
