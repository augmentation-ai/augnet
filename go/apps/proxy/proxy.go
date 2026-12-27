// Package proxy implements QuantNet's local loopback *.vpqn HTTP browser proxy
// (`vpqn proxy --listen 127.0.0.1:0`), allowing any standard web browser to load
// HTML/CSS/JS websites at `http://<name>.vpqn/` through the 3-hop post-quantum onion
// layer with zero exposed ports and zero accidental clearnet leakage.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/service"
)

// Config configures the local *.vpqn browser proxy.
type Config struct {
	ListenAddr  string // loopback only: "127.0.0.1:0" or "[::1]:0"
	Identity    *addr.Identity
	Path        []onion.HopSpec
	Aliases     *addr.AliasBook
	Revocations *safety.RevocationList
	CookieJar   *service.EncryptedCookieJar
}

// Proxy is a running loopback-only HTTP proxy bridging local browsers to 3-hop *.vpqn websites.
type Proxy struct {
	ln     net.Listener
	srv    *http.Server
	client *service.Client
	cfg    Config
}

// Start starts the loopback-only *.vpqn browser proxy.
func Start(cfg Config) (*Proxy, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if !isLoopbackListen(cfg.ListenAddr) {
		return nil, fmt.Errorf("proxy: listen address %q must be loopback (127.0.0.1 or [::1])", cfg.ListenAddr)
	}
	if len(cfg.Path) < 3 {
		return nil, errors.New("proxy: at least 3 relay hops required")
	}
	id := cfg.Identity
	if id == nil {
		var err error
		id, err = addr.GenerateIdentity()
		if err != nil {
			return nil, err
		}
		cfg.Identity = id
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		ln:  ln,
		cfg: cfg,
		client: service.NewClient(service.ClientConfig{
			Identity:    id,
			Path:        cfg.Path,
			Aliases:     cfg.Aliases,
			Revocations: cfg.Revocations,
			CookieJar:   cfg.CookieJar,
		}),
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.handleHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

// Addr returns the bound loopback address (e.g. "127.0.0.1:41235").
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// Close gracefully stops the proxy listener.
func (p *Proxy) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return p.srv.Shutdown(ctx)
}

func isLoopbackListen(listenAddr string) bool {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		http.Error(w, "vpqn proxy: raw CONNECT tunnels disabled; use http://<name>.vpqn/ over PQ onion", http.StatusForbidden)
		return
	}
	host := r.URL.Hostname()
	if host == "" {
		h, _, err := net.SplitHostPort(r.Host)
		if err == nil {
			host = h
		} else {
			host = r.Host
		}
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if !strings.HasSuffix(host, addr.Suffix) {
		// Fail closed on any clearnet host so a browser configured with this proxy NEVER leaks clearnet DNS/IP!
		http.Error(w, "vpqn proxy: only *.vpqn hosts are allowed (clearnet leak blocked)", http.StatusForbidden)
		return
	}

	var reqBody []byte
	if r.Body != nil {
		b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "vpqn proxy: read body failed", http.StatusBadRequest)
			return
		}
		reqBody = b
	}

	reqPath := r.URL.RequestURI()
	if strings.HasPrefix(reqPath, "http://") || strings.HasPrefix(reqPath, "https://") {
		reqPath = r.URL.Path
		if reqPath == "" {
			reqPath = "/"
		}
		if r.URL.RawQuery != "" {
			reqPath += "?" + r.URL.RawQuery
		}
	}

	resp, err := p.client.Visit(r.Context(), host, service.Envelope{
		Kind:        service.KindHTTP,
		Action:      "request",
		Method:      r.Method,
		Path:        reqPath,
		ContentType: r.Header.Get("Content-Type"),
		Payload:     reqBody,
	})
	if err != nil {
		code := http.StatusBadGateway
		if strings.Contains(strings.ToLower(err.Error()), "revoked") ||
			strings.Contains(strings.ToLower(err.Error()), "safety") ||
			strings.Contains(strings.ToLower(err.Error()), "denied") {
			code = http.StatusForbidden
		}
		http.Error(w, "vpqn proxy: "+err.Error(), code)
		return
	}

	// Inject strict browser security & PQ provenance headers blocking clearnet subresource leaks.
	ct := strings.TrimSpace(resp.ContentType)
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; base-uri 'self'; form-action 'self'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-VPQN-Verified-Address", resp.SourceAddress)
	w.Header().Set("X-VPQN-PQ-Verified", fmt.Sprintf("%t", resp.PQVerified))
	w.Header().Set("X-VPQN-Circuit-Hops", fmt.Sprintf("%d", resp.CircuitHops))
	w.Header().Set("X-VPQN-Trust-Boundary", resp.TrustBoundary)

	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	} else if status < 100 || status > 599 {
		status = http.StatusBadGateway
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(resp.Data))
}
