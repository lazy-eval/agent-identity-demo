// Command broker is a small token broker for AI agents.
//
// A person signs in once, in a browser, through the broker. The broker keeps the
// refresh token the identity provider hands back, encrypted, where the agent cannot
// read it. For every step of its work the agent asks the broker for a token
// (OAuth 2.0 Token Exchange, RFC 8693). It proves who *it* is with its own client
// credentials (the actor token) and names the use case it is working on. The broker
// checks with the identity provider that the person's session is still alive, then
// mints a short-lived JWT that names the person (sub), the agent (act.sub) and the use
// case. The data platform checks that token on every query.
//
// The agent never holds a credential that outlives a few minutes or reaches beyond one
// use case. The person never signs in again unless the identity provider says so.
//
// Standard library only, so it builds anywhere Go does.
package main

import (
	"log"
	"net/http"
	"os"
	"strconv"
	"time"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	ttl, _ := strconv.Atoi(env("TOKEN_TTL_SECONDS", "300"))
	cfg := Config{
		IdPURL:          env("IDP_URL", "http://localhost:8180/realms/demo"),
		IdPIssuer:       env("IDP_ISSUER", "http://localhost:8180/realms/demo"),
		ClientID:        env("CLIENT_ID", "token-broker"),
		ClientSecret:    env("CLIENT_SECRET", "broker-secret-change-me"),
		PublicURL:       env("PUBLIC_URL", "http://localhost:8081"),
		Issuer:          env("BROKER_ISSUER", "https://broker.demo.local"),
		Audience:        env("AUDIENCE", "trino"),
		OPAURL:          env("OPA_URL", "http://localhost:8181"),
		TokenTTL:        time.Duration(ttl) * time.Second,
		AllowedUseCases: splitList(env("USE_CASES", "segment-report,order-trends")),
	}
	b, err := NewBroker(cfg)
	if err != nil {
		log.Fatal(err)
	}
	// Publish the broker's public key to OPA so the policy can verify tokens.
	// Retry for a while: OPA may still be starting.
	go func() {
		for i := 0; i < 60; i++ {
			if err := b.PublishKeys(); err == nil {
				log.Printf("published signing key %s to OPA", b.kid)
				return
			} else if i == 59 {
				log.Printf("could not publish key to OPA: %v", err)
			}
			time.Sleep(2 * time.Second)
		}
	}()
	addr := env("LISTEN", ":8081")
	log.Printf("broker listening on %s (issuer %s, token ttl %s)", addr, cfg.Issuer, cfg.TokenTTL)
	log.Fatal(http.ListenAndServe(addr, b.Routes()))
}
