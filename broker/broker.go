package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	typeSessionHandle  = "urn:lazyeval:params:oauth:token-type:session-handle"
	typeAccessToken    = "urn:ietf:params:oauth:token-type:access_token"
	typeJWT            = "urn:ietf:params:oauth:token-type:jwt"
)

type Config struct {
	IdPURL, IdPIssuer      string // where to call the IdP, and the issuer its tokens carry
	ClientID, ClientSecret string // the broker's own client at the IdP
	PublicURL              string // where browsers reach the broker
	Issuer, Audience       string // what the broker's tokens say
	OPAURL                 string
	TokenTTL               time.Duration
	AllowedUseCases        []string
	Now                    func() time.Time // for tests
}

// grant is what the person approved at sign-in: this agent, these use cases.
type grant struct {
	User     string
	Agent    string
	UseCases []string
	sealed   []byte // the IdP refresh token, encrypted with the vault key
}

type pending struct {
	Agent, Verifier string
	UseCases        []string
	Created         time.Time
}

type Broker struct {
	cfg     Config
	http    *http.Client
	idpKeys *keySet
	key     *rsa.PrivateKey
	kid     string
	vault   cipher.AEAD

	mu       sync.Mutex
	pending  map[string]pending
	sessions map[string]*grant // keyed by session handle
	revoked  map[string]bool   // subjects revoked at the broker

	Stats struct {
		Logins, Minted, Denied, Refreshes, RefreshFailures atomic.Int64
	}
}

func NewBroker(cfg Config) (*Broker, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(key.PublicKey.N.Bytes())
	// The vault key lives only in this process. In production this is a KMS or HSM key.
	vk := make([]byte, 32)
	if _, err := rand.Read(vk); err != nil {
		return nil, err
	}
	blk, _ := aes.NewCipher(vk)
	aead, _ := cipher.NewGCM(blk)
	hc := &http.Client{Timeout: 10 * time.Second}
	return &Broker{
		cfg: cfg, http: hc, key: key, kid: "broker-" + hex.EncodeToString(sum[:4]), vault: aead,
		idpKeys:  &keySet{url: cfg.IdPURL + "/protocol/openid-connect/certs", client: hc},
		pending:  map[string]pending{},
		sessions: map[string]*grant{},
		revoked:  map[string]bool{},
	}, nil
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b64.EncodeToString(b)
}

func (b *Broker) seal(plain string) []byte {
	nonce := make([]byte, b.vault.NonceSize())
	_, _ = rand.Read(nonce)
	return b.vault.Seal(nonce, nonce, []byte(plain), nil)
}

func (b *Broker) open(sealed []byte) (string, error) {
	ns := b.vault.NonceSize()
	if len(sealed) < ns {
		return "", errors.New("sealed value too short")
	}
	p, err := b.vault.Open(nil, sealed[:ns], sealed[ns:], nil)
	return string(p), err
}

func (b *Broker) Routes() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /login", b.login)
	m.HandleFunc("GET /callback", b.callback)
	m.HandleFunc("POST /token", b.token)
	m.HandleFunc("POST /revoke", b.revoke)
	m.HandleFunc("GET /jwks", b.jwks)
	m.HandleFunc("GET /stats", b.stats)
	return m
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func oauthError(w http.ResponseWriter, code int, kind, desc string) {
	writeJSON(w, code, map[string]string{"error": kind, "error_description": desc})
}

// login starts the one sign-in a person does: authorization code flow with PKCE.
// The query names the agent and the use cases the person is approving it for.
func (b *Broker) login(w http.ResponseWriter, r *http.Request) {
	agent := r.URL.Query().Get("agent")
	ucs := splitList(r.URL.Query().Get("use_cases"))
	if agent == "" || len(ucs) == 0 {
		http.Error(w, "agent and use_cases are required", http.StatusBadRequest)
		return
	}
	for _, uc := range ucs {
		if !contains(b.cfg.AllowedUseCases, uc) {
			http.Error(w, "unknown use case "+uc, http.StatusBadRequest)
			return
		}
	}
	state, verifier := randomString(24), randomString(48)
	b.mu.Lock()
	b.pending[state] = pending{Agent: agent, UseCases: ucs, Verifier: verifier, Created: b.cfg.Now()}
	b.mu.Unlock()
	ch := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {b.cfg.ClientID}, "response_type": {"code"}, "scope": {"openid"},
		"redirect_uri": {b.cfg.PublicURL + "/callback"}, "state": {state},
		"code_challenge": {b64.EncodeToString(ch[:])}, "code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, b.cfg.IdPIssuer+"/protocol/openid-connect/auth?"+q.Encode(), http.StatusFound)
}

type idpTokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
}

func (b *Broker) idpToken(form url.Values) (*idpTokens, int, error) {
	form.Set("client_id", b.cfg.ClientID)
	form.Set("client_secret", b.cfg.ClientSecret)
	resp, err := b.http.PostForm(b.cfg.IdPURL+"/protocol/openid-connect/token", form)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	var t idpTokens
	body, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(body, &t)
	if resp.StatusCode != http.StatusOK {
		return &t, resp.StatusCode, fmt.Errorf("idp returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return &t, resp.StatusCode, nil
}

func (b *Broker) callback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	b.mu.Lock()
	p, ok := b.pending[state]
	delete(b.pending, state)
	b.mu.Unlock()
	if !ok || b.cfg.Now().Sub(p.Created) > 10*time.Minute {
		http.Error(w, "unknown or expired sign-in", http.StatusBadRequest)
		return
	}
	t, _, err := b.idpToken(url.Values{
		"grant_type": {"authorization_code"}, "code": {r.URL.Query().Get("code")},
		"redirect_uri": {b.cfg.PublicURL + "/callback"}, "code_verifier": {p.Verifier},
	})
	if err != nil {
		http.Error(w, "sign-in failed", http.StatusBadGateway)
		log.Printf("callback: %v", err)
		return
	}
	claims, err := verifyJWT(t.AccessToken, b.idpKeys.get, b.cfg.IdPIssuer, b.cfg.Now())
	if err != nil {
		http.Error(w, "sign-in failed", http.StatusBadGateway)
		log.Printf("callback: idp token: %v", err)
		return
	}
	user, _ := claims["preferred_username"].(string)
	handle := randomString(32)
	b.mu.Lock()
	b.sessions[handle] = &grant{User: user, Agent: p.Agent, UseCases: p.UseCases, sealed: b.seal(t.RefreshToken)}
	b.mu.Unlock()
	b.Stats.Logins.Add(1)
	log.Printf("sign-in: %s approved agent %s for %v", user, p.Agent, p.UseCases)
	// In a real deployment the handle goes to the agent platform, not to a web page.
	// It is useless on its own: the agent must also prove its own identity at /token.
	writeJSON(w, http.StatusOK, map[string]any{"session_handle": handle, "user": user, "agent": p.Agent, "use_cases": p.UseCases})
}

// token implements the RFC 8693 token exchange the agent calls before each step.
func (b *Broker) token(w http.ResponseWriter, r *http.Request) {
	deny := func(code int, kind, desc string) {
		b.Stats.Denied.Add(1)
		oauthError(w, code, kind, desc)
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != grantTokenExchange {
		deny(400, "unsupported_grant_type", "only token exchange is supported")
		return
	}
	f := r.PostForm
	if f.Get("subject_token_type") != typeSessionHandle || f.Get("actor_token_type") != typeAccessToken {
		deny(400, "invalid_request", "subject must be a session handle and actor an access token")
		return
	}
	if aud := f.Get("audience"); aud != b.cfg.Audience {
		deny(400, "invalid_target", "unknown audience")
		return
	}
	useCase := strings.TrimPrefix(f.Get("scope"), "use_case:")
	// 1. Who is the agent? It proves that with its own credentials, not the person's.
	actor, err := verifyJWT(f.Get("actor_token"), b.idpKeys.get, b.cfg.IdPIssuer, b.cfg.Now())
	if err != nil {
		deny(401, "invalid_client", "actor token: "+err.Error())
		return
	}
	agent, _ := actor["azp"].(string)
	// 2. Did the person approve this agent, for this use case?
	b.mu.Lock()
	g, ok := b.sessions[f.Get("subject_token")]
	b.mu.Unlock()
	if !ok {
		deny(400, "invalid_grant", "no such session")
		return
	}
	if g.Agent != agent {
		deny(403, "invalid_grant", "session was approved for a different agent")
		return
	}
	if !contains(g.UseCases, useCase) {
		deny(403, "invalid_scope", "use case not approved for this session")
		return
	}
	b.mu.Lock()
	revoked := b.revoked[g.User]
	b.mu.Unlock()
	if revoked {
		deny(401, "invalid_grant", "subject revoked")
		return
	}
	// 3. Is the person's session still alive at the IdP? Refreshing asks exactly that,
	// so a sign-out, a disabled account or a session limit stops the agent here.
	rt, err := b.open(g.sealed)
	if err != nil {
		deny(500, "server_error", "vault")
		return
	}
	t, code, err := b.idpToken(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	b.Stats.Refreshes.Add(1)
	if err != nil {
		b.Stats.RefreshFailures.Add(1)
		if code == 400 || code == 401 {
			b.mu.Lock()
			delete(b.sessions, f.Get("subject_token"))
			b.mu.Unlock()
			deny(401, "invalid_grant", "the person's session has ended; they need to sign in again")
			return
		}
		deny(502, "temporarily_unavailable", "identity provider unreachable")
		return
	}
	user, err := verifyJWT(t.AccessToken, b.idpKeys.get, b.cfg.IdPIssuer, b.cfg.Now())
	if err != nil {
		deny(502, "server_error", "idp token: "+err.Error())
		return
	}
	b.mu.Lock()
	g.sealed = b.seal(t.RefreshToken) // refresh tokens rotate
	b.mu.Unlock()
	// 4. Mint a token for one person, one agent, one use case, a few minutes.
	now := b.cfg.Now()
	claims := map[string]any{
		"iss": b.cfg.Issuer, "aud": b.cfg.Audience, "sub": g.User,
		"act": map[string]any{"sub": agent}, "use_case": useCase,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(b.cfg.TokenTTL).Unix(),
		"jti": randomString(12),
	}
	if c, ok := user["country"]; ok {
		claims["country"] = c
	}
	tok, err := signJWT(b.key, b.kid, claims)
	if err != nil {
		deny(500, "server_error", "sign")
		return
	}
	b.Stats.Minted.Add(1)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": tok, "issued_token_type": typeJWT, "token_type": "N_A",
		"expires_in": int(b.cfg.TokenTTL.Seconds()), "scope": "use_case:" + useCase,
	})
}

// revoke stops a person's agents at once: no new tokens from the broker, and OPA
// refuses tokens already issued. In production this is driven by IdP events
// (for example the Shared Signals Framework), not a manual call.
func (b *Broker) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", 400)
		return
	}
	sub := r.PostForm.Get("sub")
	if sub == "" {
		http.Error(w, "sub required", 400)
		return
	}
	b.mu.Lock()
	b.revoked[sub] = true
	for h, g := range b.sessions {
		if g.User == sub {
			delete(b.sessions, h)
		}
	}
	b.mu.Unlock()
	if err := b.opaPut("/v1/data/revoked/subjects/"+url.PathEscape(sub), true); err != nil {
		http.Error(w, "revoked at broker, but OPA push failed: "+err.Error(), 502)
		return
	}
	writeJSON(w, 200, map[string]any{"revoked": sub})
}

func (b *Broker) jwks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"keys": []jwk{publicJWK(&b.key.PublicKey, b.kid)}})
}

func (b *Broker) stats(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	active := len(b.sessions)
	b.mu.Unlock()
	writeJSON(w, 200, map[string]int64{
		"sign_ins": b.Stats.Logins.Load(), "tokens_minted": b.Stats.Minted.Load(),
		"exchanges_denied": b.Stats.Denied.Load(), "idp_refreshes": b.Stats.Refreshes.Load(),
		"idp_refresh_failures": b.Stats.RefreshFailures.Load(), "active_sessions": int64(active),
	})
}

func (b *Broker) opaPut(path string, v any) error {
	body, _ := json.Marshal(v)
	req, _ := http.NewRequest(http.MethodPut, b.cfg.OPAURL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.http.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("OPA returned %d", resp.StatusCode)
	}
	return nil
}

// PublishKeys hands the broker's public key to OPA, which verifies every token with it.
func (b *Broker) PublishKeys() error {
	return b.opaPut("/v1/data/broker/jwks", map[string]any{"keys": []jwk{publicJWK(&b.key.PublicKey, b.kid)}})
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
