package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
)

// ClientConfig configures a sandboxed `vpqn visit` agent client.
type ClientConfig struct {
	Identity           *addr.Identity
	Path               []onion.HopSpec
	Aliases            *addr.AliasBook
	Revocations        *safety.RevocationList
	CookieJar          *EncryptedCookieJar
	AllowBinaryPrivate bool // false by default: agent vpqn visit fails closed on raw binary/media streams!
}

// Client connects to *.vpqn services over 3-hop post-quantum onion circuits with
// strict fail-closed manifest/CRL/media guardrails and untrusted-data tagging.
type Client struct {
	cfg ClientConfig
}

func NewClient(cfg ClientConfig) *Client {
	return &Client{cfg: cfg}
}

func (c *Client) resolveTarget(target string) (resolvedAddr string, aliasUsed string, err error) {
	norm := strings.ToLower(strings.TrimSpace(target))
	if addr.ValidateSyntax(norm) == nil {
		return norm, "", nil
	}
	if c.cfg.Aliases == nil {
		return "", "", fmt.Errorf("visit: %q is not a valid self-certifying .vpqn address and no alias book configured", target)
	}
	res, err := c.cfg.Aliases.Resolve(norm, time.Now())
	if err != nil {
		return "", "", fmt.Errorf("visit: resolve alias %q: %w", target, err)
	}
	return res, norm, nil
}

func (c *Client) dialVerifiedSession(ctx context.Context, target string) (*onion.Circuit, *onion.E2ESession, *ServiceManifest, string, string, error) {
	if len(c.cfg.Path) < 3 {
		return nil, nil, nil, "", "", errors.New("visit: at least 3 relay hops required")
	}
	resolved, aliasUsed, err := c.resolveTarget(target)
	if err != nil {
		return nil, nil, nil, "", "", err
	}

	// Client-side fail-closed CRL check BEFORE even opening a circuit!
	if c.cfg.Revocations != nil && c.cfg.Revocations.IsRevoked(resolved, nil) {
		return nil, nil, nil, "", "", fmt.Errorf("visit: target %s is revoked by AbuseRevocationCert (fail-closed)", resolved)
	}

	circ, err := onion.BuildCircuit(ctx, c.cfg.Path)
	if err != nil {
		return nil, nil, nil, "", "", fmt.Errorf("visit: build 3-hop PQ circuit: %w", err)
	}
	stream, desc, err := circ.JoinService(ctx, resolved)
	if err != nil {
		circ.Close()
		return nil, nil, nil, "", "", err
	}
	// Verify descriptor pubkey against CRL too!
	if c.cfg.Revocations != nil && c.cfg.Revocations.IsRevoked(desc.ServiceAddr, desc.SignPub) {
		stream.Close()
		circ.Close()
		return nil, nil, nil, "", "", fmt.Errorf("visit: target key %s is revoked (fail-closed)", desc.ServiceAddr)
	}

	e2e, err := onion.DialE2ESession(ctx, stream, desc)
	if err != nil {
		stream.Close()
		circ.Close()
		return nil, nil, nil, "", "", err
	}

	// Complete access policy challenge-response over the E2E PQ session.
	chBytes, err := e2e.Recv(ctx)
	if err != nil {
		e2e.Close()
		circ.Close()
		return nil, nil, nil, "", "", fmt.Errorf("visit: read auth challenge: %w", err)
	}
	var ch authChallenge
	if err := json.Unmarshal(chBytes, &ch); err != nil {
		e2e.Close()
		circ.Close()
		return nil, nil, nil, "", "", fmt.Errorf("visit: malformed auth challenge: %w", err)
	}
	var ar authResponse
	if ch.Required {
		if c.cfg.Identity == nil {
			e2e.Close()
			circ.Close()
			return nil, nil, nil, "", "", errors.New("visit: service requires client identity authentication")
		}
		ar.ClientPub = c.cfg.Identity.SignPub
		ar.Signature = c.cfg.Identity.Sign(ch.Challenge)
	}
	arBytes, _ := json.Marshal(ar)
	if err := e2e.Send(arBytes); err != nil {
		e2e.Close()
		circ.Close()
		return nil, nil, nil, "", "", err
	}

	// Receive & verify required signed ServiceManifest!
	manRaw, err := e2e.Recv(ctx)
	if err != nil {
		e2e.Close()
		circ.Close()
		return nil, nil, nil, "", "", fmt.Errorf("visit: read manifest: %w", err)
	}
	var manEnv Envelope
	if err := json.Unmarshal(manRaw, &manEnv); err != nil {
		e2e.Close()
		circ.Close()
		return nil, nil, nil, "", "", fmt.Errorf("visit: malformed manifest envelope: %w", err)
	}
	if manEnv.Error != "" {
		e2e.Close()
		circ.Close()
		return nil, nil, nil, "", "", fmt.Errorf("visit: service denied access: %s", manEnv.Error)
	}
	if err := manEnv.Manifest.Verify(resolved); err != nil {
		e2e.Close()
		circ.Close()
		return nil, nil, nil, "", "", fmt.Errorf("visit: fail-closed invalid service manifest: %w", err)
	}
	return circ, e2e, manEnv.Manifest, resolved, aliasUsed, nil
}

// DiscoverManifest connects over a 3-hop PQ circuit and returns the verified signed ServiceManifest
// (including MCP-over-.vpqn tool schemas and micro-prices).
func (c *Client) DiscoverManifest(ctx context.Context, target string) (*ServiceManifest, error) {
	circ, e2e, manifest, _, _, err := c.dialVerifiedSession(ctx, target)
	if err != nil {
		return nil, err
	}
	defer circ.Close()
	defer e2e.Close()
	return manifest, nil
}

// Visit sends one typed Envelope over a 3-hop PQ circuit to target (*.vpqn or signed alias),
// enforces fail-closed client guardrails, and returns a strictly tagged UntrustedResponse.
func (c *Client) Visit(ctx context.Context, target string, req Envelope) (*UntrustedResponse, error) {
	circ, e2e, manifest, resolved, aliasUsed, err := c.dialVerifiedSession(ctx, target)
	if err != nil {
		return nil, err
	}
	defer circ.Close()
	defer e2e.Close()

	// Automatically attach origin-bound, key-bound BotCookie proof if present in local EncryptedCookieJar.
	if req.Cookie == nil && c.cfg.CookieJar != nil && c.cfg.Identity != nil {
		if cookies := c.cfg.CookieJar.GetForOrigin(resolved, time.Now()); len(cookies) > 0 {
			var nb [12]byte
			_, _ = rand.Read(nb[:])
			nonce := hex.EncodeToString(nb[:])
			proof, err := cookies[0].CreateProof(c.cfg.Identity, nonce, time.Now())
			if err == nil {
				req.Cookie = cookies[0]
				req.CookieProof = proof
				req.RequestNonce = nonce
			}
		}
	}

	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := e2e.Send(reqBytes); err != nil {
		return nil, err
	}

	respRaw, err := e2e.Recv(ctx)
	if err != nil {
		return nil, err
	}
	var respEnv Envelope
	if err := json.Unmarshal(respRaw, &respEnv); err != nil {
		return nil, fmt.Errorf("visit: malformed response envelope: %w", err)
	}
	if respEnv.Error != "" {
		return nil, fmt.Errorf("visit: remote service error (%d): %s", respEnv.Status, respEnv.Error)
	}

	// Client guardrail: fail closed on unverified raw binary/media streams by default
	// (and ALWAYS fail closed on public directory services).
	allowBinary := c.cfg.AllowBinaryPrivate && manifest.AccessMode != AccessPublic
	if !allowBinary && len(respEnv.Payload) > 0 {
		if err := safety.ValidatePublicPayload(manifest.Profile, respEnv.ContentType, respEnv.Payload); err != nil {
			return nil, fmt.Errorf("visit: client safety guardrail blocked response: %w", err)
		}
	}

	// Store any origin-bound BotCookie issued by this exact service into the local encrypted jar.
	if respEnv.Cookie != nil && c.cfg.CookieJar != nil && strings.EqualFold(respEnv.Cookie.OriginAddr, resolved) {
		_ = c.cfg.CookieJar.Store(respEnv.Cookie)
	}

	return wrapUntrusted(resolved, aliasUsed, circ.Hops(), manifest, respEnv), nil
}

// CallMCP invokes a structured MCP JSON-RPC 2.0 `tools/call` method on a *.vpqn service.
func (c *Client) CallMCP(ctx context.Context, target, toolName string, arguments map[string]any) (*UntrustedResponse, error) {
	rpc := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": arguments,
		},
	}
	payload, err := json.Marshal(rpc)
	if err != nil {
		return nil, err
	}
	return c.Visit(ctx, target, Envelope{
		Kind:        KindMCP,
		Action:      "request",
		Method:      "POST",
		Path:        "/mcp",
		ContentType: "application/json",
		Payload:     payload,
	})
}
