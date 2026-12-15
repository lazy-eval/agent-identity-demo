package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeIdP is a tiny OpenID provider: it signs tokens and can end a session.
type fakeIdP struct {
	srv     *httptest.Server
	key     *rsa.PrivateKey
	mu      sync.Mutex
	ended   bool
	logins  int
	refresh int
}

func newFakeIdP(t *testing.T) *fakeIdP {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeIdP{key: k}
	m := http.NewServeMux()
	m.HandleFunc("GET /protocol/openid-connect/certs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"keys": []jwk{publicJWK(&k.PublicKey, "idp-1")}})
	})
	m.HandleFunc("POST /protocol/openid-connect/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.PostForm.Get("grant_type") {
		case "authorization_code":
			f.logins++
		case "refresh_token":
			f.refresh++
			if f.ended {
				oauthError(w, 400, "invalid_grant", "Session not active")
				return
			}
		}
		writeJSON(w, 200, map[string]string{
			"access_token":  f.sign(map[string]any{"preferred_username": "maya", "azp": "token-broker", "country": "FRANCE"}, time.Now().Add(5*time.Minute)),
			"refresh_token": randomString(16),
		})
	})
	f.srv = httptest.NewServer(m)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) sign(c map[string]any, exp time.Time) string {
	c["iss"] = f.srv.URL
	c["exp"] = exp.Unix()
	tok, _ := signJWT(f.key, "idp-1", c)
	return tok
}

func (f *fakeIdP) agentToken(agent string, exp time.Time) string {
	return f.sign(map[string]any{"azp": agent, "sub": "service-account-" + agent}, exp)
}

type rig struct {
	idp    *fakeIdP
	broker *Broker
	srv    *httptest.Server
	opa    map[string]string
}

func newRig(t *testing.T) *rig {
	idp := newFakeIdP(t)
	r := &rig{idp: idp, opa: map[string]string{}}
	var mu sync.Mutex
	opa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		mu.Lock()
		r.opa[req.URL.Path] = string(body)
		mu.Unlock()
		w.WriteHeader(204)
	}))
	t.Cleanup(opa.Close)
	b, err := NewBroker(Config{
		IdPURL: idp.srv.URL, IdPIssuer: idp.srv.URL, ClientID: "token-broker", ClientSecret: "x",
		PublicURL: "http://broker.test", Issuer: "https://broker.demo.local", Audience: "trino",
		OPAURL: opa.URL, TokenTTL: 5 * time.Minute, AllowedUseCases: []string{"segment-report", "order-trends"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.broker = b
	r.srv = httptest.NewServer(b.Routes())
	t.Cleanup(r.srv.Close)
	return r
}

// signIn walks the browser part of the flow and returns the session handle.
func (r *rig) signIn(t *testing.T, agent, useCases string) string {
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(r.srv.URL + "/login?agent=" + agent + "&use_cases=" + useCases)
	if err != nil || resp.StatusCode != 302 {
		t.Fatalf("login: %v %v", err, resp.Status)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("login must use PKCE")
	}
	state := loc.Query().Get("state")
	resp, err = http.Get(r.srv.URL + "/callback?code=abc&state=" + url.QueryEscape(state))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("callback: %v %v", err, resp.Status)
	}
	var out struct {
		SessionHandle string `json:"session_handle"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	return out.SessionHandle
}

func (r *rig) exchange(handle, actor, useCase string) (int, map[string]any) {
	resp, err := http.PostForm(r.srv.URL+"/token", url.Values{
		"grant_type": {grantTokenExchange}, "subject_token": {handle}, "subject_token_type": {typeSessionHandle},
		"actor_token": {actor}, "actor_token_type": {typeAccessToken}, "audience": {"trino"}, "scope": {"use_case:" + useCase},
	})
	if err != nil {
		return 0, nil
	}
	var body map[string]any
	json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func TestExchangeMintsShortLivedTokenForPersonAgentAndUseCase(t *testing.T) {
	r := newRig(t)
	h := r.signIn(t, "report-agent", "segment-report")
	code, body := r.exchange(h, r.idp.agentToken("report-agent", time.Now().Add(time.Minute)), "segment-report")
	if code != 200 {
		t.Fatalf("exchange: %d %v", code, body)
	}
	tok := body["access_token"].(string)
	keys := func(kid string) (*rsa.PublicKey, error) { return &r.broker.key.PublicKey, nil }
	c, err := verifyJWT(tok, keys, "https://broker.demo.local", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if c["sub"] != "maya" || c["use_case"] != "segment-report" || c["aud"] != "trino" || c["country"] != "FRANCE" {
		t.Fatalf("claims: %v", c)
	}
	if c["act"].(map[string]any)["sub"] != "report-agent" {
		t.Fatalf("act: %v", c["act"])
	}
	if life := c["exp"].(float64) - c["iat"].(float64); life != 300 {
		t.Fatalf("lifetime %v, want 300", life)
	}
	if _, err := verifyJWT(tok, keys, "https://broker.demo.local", time.Now().Add(301*time.Second)); err == nil {
		t.Fatal("token must be dead after 5 minutes")
	}
}

func TestManyStepsOneSignIn(t *testing.T) {
	r := newRig(t)
	h := r.signIn(t, "report-agent", "segment-report")
	for i := 0; i < 50; i++ {
		if code, body := r.exchange(h, r.idp.agentToken("report-agent", time.Now().Add(time.Minute)), "segment-report"); code != 200 {
			t.Fatalf("step %d: %d %v", i, code, body)
		}
	}
	if r.idp.logins != 1 || r.idp.refresh != 50 {
		t.Fatalf("logins %d refreshes %d", r.idp.logins, r.idp.refresh)
	}
}

func TestDenials(t *testing.T) {
	r := newRig(t)
	h := r.signIn(t, "report-agent", "segment-report")
	good := r.idp.agentToken("report-agent", time.Now().Add(time.Minute))
	cases := []struct {
		name, handle, actor, useCase string
		want                         int
	}{
		{"another agent holding the handle", h, r.idp.agentToken("other-agent", time.Now().Add(time.Minute)), "segment-report", 403},
		{"use case the person did not approve", h, good, "order-trends", 403},
		{"expired agent credential", h, r.idp.agentToken("report-agent", time.Now().Add(-time.Second)), "segment-report", 401},
		{"forged agent credential", h, strings.TrimSuffix(good, good[len(good)-4:]) + "AAAA", "segment-report", 401},
		{"guessed handle", "not-a-handle", good, "segment-report", 400},
	}
	for _, c := range cases {
		if code, body := r.exchange(c.handle, c.actor, c.useCase); code != c.want {
			t.Errorf("%s: got %d %v, want %d", c.name, code, body, c.want)
		}
	}
}

func TestSignOutAtIdPStopsTheAgent(t *testing.T) {
	r := newRig(t)
	h := r.signIn(t, "report-agent", "segment-report")
	actor := r.idp.agentToken("report-agent", time.Now().Add(time.Minute))
	r.idp.mu.Lock()
	r.idp.ended = true
	r.idp.mu.Unlock()
	if code, _ := r.exchange(h, actor, "segment-report"); code != 401 {
		t.Fatalf("got %d, want 401 after the IdP session ended", code)
	}
	r.idp.mu.Lock()
	r.idp.ended = false
	r.idp.mu.Unlock()
	if code, _ := r.exchange(h, actor, "segment-report"); code != 400 {
		t.Fatalf("session must be gone for good, got %d", code)
	}
}

func TestRevokePushesToOPA(t *testing.T) {
	r := newRig(t)
	h := r.signIn(t, "report-agent", "segment-report")
	resp, _ := http.PostForm(r.srv.URL+"/revoke", url.Values{"sub": {"maya"}})
	if resp.StatusCode != 200 {
		t.Fatalf("revoke: %s", resp.Status)
	}
	if r.opa["/v1/data/revoked/subjects/maya"] != "true" {
		t.Fatalf("OPA not told: %v", r.opa)
	}
	if code, _ := r.exchange(h, r.idp.agentToken("report-agent", time.Now().Add(time.Minute)), "segment-report"); code == 200 {
		t.Fatal("revoked person must get no new tokens")
	}
}

func TestVaultNeverStoresPlainRefreshToken(t *testing.T) {
	r := newRig(t)
	sealed := r.broker.seal("refresh-token-value")
	if strings.Contains(string(sealed), "refresh-token-value") {
		t.Fatal("sealed value contains the plain token")
	}
	if got, _ := r.broker.open(sealed); got != "refresh-token-value" {
		t.Fatal("round trip failed")
	}
}
