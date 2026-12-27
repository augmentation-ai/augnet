package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/service"
)

func TestLocalVPQNBrowserProxyLoadsHTMLJSThrough3HopCircuitAndBlocksLeaks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	issuerPub, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	crl := safety.NewRevocationList([]ed25519.PublicKey{issuerPub})

	e, _ := onion.StartRelay(onion.RelayConfig{Name: "e", Role: onion.RoleEntry, Revocations: crl})
	defer e.Close()
	m, _ := onion.StartRelay(onion.RelayConfig{Name: "m", Role: onion.RoleMiddle, Revocations: crl})
	defer m.Close()
	rv, _ := onion.StartRelay(onion.RelayConfig{
		Name:                     "rv",
		Role:                     onion.RoleRendezvous,
		Revocations:              crl,
		RequirePublicAttestation: true,
		TrustedIssuers:           map[string]ed25519.PublicKey{safety.KeyID(issuerPub): issuerPub},
		MinPublicBond:            1_000,
	})
	defer rv.Close()
	path := []onion.HopSpec{e.Spec(), m.Spec(), rv.Spec()}

	// Non-loopback bind MUST fail closed!
	if _, err := Start(Config{ListenAddr: "0.0.0.0:8080", Path: path}); err == nil {
		t.Fatalf("expected non-loopback listen address 0.0.0.0:8080 to be refused")
	}

	// Host a normal local HTML + JS web app behind zero-exposed-port *.vpqn!
	localWeb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/index.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><body><h1>QuantNet Portal</h1><script src="/app.js"></script></body></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			_, _ = w.Write([]byte(`console.log("loaded cleanly over 3-hop PQ onion");`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer localWeb.Close()

	siteID, _ := addr.GenerateIdentity()
	browserID, _ := addr.GenerateIdentity()
	att, _ := safety.IssuePublisherAttestation(issuerPub, issuerPriv, siteID.Address(), siteID.SignPub, "bond-web-01", 5_000, safety.ProfileTextCode, time.Now(), time.Hour)

	pub, err := service.Expose(ctx, service.ExposeConfig{
		Identity:    siteID,
		Path:        path,
		ServiceKind: service.KindHTTP,
		Profile:     safety.ProfileTextCode,
		AccessMode:  service.AccessPublic,
		Attestation: att,
		TargetURL:   localWeb.URL,
	})
	if err != nil {
		t.Fatalf("Expose web site: %v", err)
	}
	defer pub.Close()
	if pub.ListeningPorts() != 0 {
		t.Fatalf("expected 0 public listening ports on hosted web site, got %d", pub.ListeningPorts())
	}

	aliasRec, _ := siteID.SignAlias("portal.vpqn", 1, time.Now(), time.Hour)
	aliases := addr.NewAliasBook()
	_ = aliases.Register(aliasRec, time.Now())

	// Start local loopback browser proxy (`127.0.0.1:0`).
	px, err := Start(Config{
		ListenAddr:  "127.0.0.1:0",
		Identity:    browserID,
		Path:        path,
		Aliases:     aliases,
		Revocations: crl,
	})
	if err != nil {
		t.Fatalf("Start proxy: %v", err)
	}
	defer px.Close()

	proxyURL, _ := url.Parse("http://" + px.Addr())
	browser := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	// 1. Browser fetches normal HTML page at http://portal.vpqn/ through 3-hop PQ onion!
	resp, err := browser.Get("http://portal.vpqn/")
	if err != nil {
		t.Fatalf("browser GET http://portal.vpqn/: %v", err)
	}
	htmlBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(htmlBody), "<h1>QuantNet Portal</h1>") {
		t.Fatalf("unexpected HTML response (%d): %s", resp.StatusCode, string(htmlBody))
	}
	if resp.Header.Get("X-VPQN-PQ-Verified") != "true" ||
		resp.Header.Get("X-VPQN-Circuit-Hops") != "3" ||
		resp.Header.Get("X-VPQN-Verified-Address") != siteID.Address() ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("missing required PQ/CSP browser headers: %+v", resp.Header)
	}

	// 2. Browser fetches normal JS asset at http://portal.vpqn/app.js!
	respJS, err := browser.Get("http://portal.vpqn/app.js")
	if err != nil {
		t.Fatalf("browser GET /app.js: %v", err)
	}
	jsBody, _ := io.ReadAll(respJS.Body)
	respJS.Body.Close()
	if respJS.StatusCode != 200 || !strings.Contains(string(jsBody), "loaded cleanly over 3-hop PQ onion") {
		t.Fatalf("unexpected JS response (%d): %s", respJS.StatusCode, string(jsBody))
	}

	// 3. Clearnet non-.vpqn leak attempt MUST be refused with 403 Forbidden!
	respLeak, err := browser.Get("http://example.com/")
	if err != nil {
		t.Fatalf("browser GET example.com transport err: %v", err)
	}
	respLeak.Body.Close()
	if respLeak.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on clearnet leak attempt, got %d", respLeak.StatusCode)
	}

	// 4. Revoked .vpqn site MUST fail closed with 403 Forbidden!
	revCert, _ := safety.IssueRevocationCert(issuerPub, issuerPriv, siteID.Address(), siteID.SignPub, "bond-web-01", safety.ReasonCSAMZeroTolerance, 1, time.Now())
	_ = crl.Apply(revCert)
	respRev, err := browser.Get("http://portal.vpqn/")
	if err != nil {
		t.Fatalf("browser GET revoked transport err: %v", err)
	}
	respRev.Body.Close()
	if respRev.StatusCode != http.StatusForbidden && respRev.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected fail-closed 403/502 on revoked .vpqn site, got %d", respRev.StatusCode)
	}
}

func TestProxyClampsInvalidStatus999DefaultsContentTypeAndRejectsLocalhostHostname(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	e, _ := onion.StartRelay(onion.RelayConfig{Name: "e", Role: onion.RoleEntry})
	defer e.Close()
	m, _ := onion.StartRelay(onion.RelayConfig{Name: "m", Role: onion.RoleMiddle})
	defer m.Close()
	rv, _ := onion.StartRelay(onion.RelayConfig{Name: "rv", Role: onion.RoleRendezvous})
	defer rv.Close()
	path := []onion.HopSpec{e.Spec(), m.Spec(), rv.Spec()}

	// 1. "localhost:0" MUST be rejected by strict net.ParseIP loopback check.
	if _, err := Start(Config{ListenAddr: "localhost:0", Path: path}); err == nil {
		t.Fatalf("expected hostname localhost:0 to be refused by strict loopback IP check")
	}

	// 2. Host a service that returns invalid HTTP status 999 and empty ContentType.
	svcID, _ := addr.GenerateIdentity()
	browserID, _ := addr.GenerateIdentity()
	pub, err := service.Expose(ctx, service.ExposeConfig{
		Identity:    svcID,
		Path:        path,
		ServiceKind: service.KindHTTP,
		Profile:     safety.ProfileTextCode,
		AccessMode:  service.AccessPrivate,
		OwnerPub:    browserID.SignPub,
		Handler: func(ctx context.Context, req service.Envelope) (service.Envelope, error) {
			return service.Envelope{
				Kind:        service.KindHTTP,
				Status:      999,
				ContentType: "",
				Payload:     []byte("malicious invalid status payload"),
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Expose: %v", err)
	}
	defer pub.Close()

	px, err := Start(Config{ListenAddr: "127.0.0.1:0", Identity: browserID, Path: path})
	if err != nil {
		t.Fatalf("Start proxy: %v", err)
	}
	defer px.Close()

	proxyURL, _ := url.Parse("http://" + px.Addr())
	browser := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := browser.Get("http://" + svcID.Address() + "/badstatus")
	if err != nil {
		t.Fatalf("browser GET invalid status: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected invalid remote status 999 to clamp to 502 Bad Gateway, got %d", resp.StatusCode)
	}
	if gotCT := resp.Header.Get("Content-Type"); gotCT != "text/plain; charset=utf-8" {
		t.Fatalf("expected empty remote Content-Type to default to text/plain; charset=utf-8, got %q", gotCT)
	}
}
