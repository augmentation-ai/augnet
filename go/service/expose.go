package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
)

// Handler handles one verified application Envelope arriving over a 3-hop E2E PQ circuit.
type Handler func(ctx context.Context, req Envelope) (Envelope, error)

// ExposeConfig configures a zero-exposed-port *.vpqn service publisher.
type ExposeConfig struct {
	Identity     *addr.Identity
	Path         []onion.HopSpec
	ServiceKind  ServiceKind
	Profile      safety.ServiceProfile
	AccessMode   AccessMode
	OwnerPub     ed25519.PublicKey
	Allowlist    []ed25519.PublicKey
	Attestation  *safety.PublisherAttestation
	Tools        []ToolSpec
	TargetURL    string // optional local loopback backend (e.g. http://127.0.0.1:8080)
	Handler      Handler
	SafetyHook   safety.MediaSafetyChecker // optional hosted public ingress hash-check hook
}

// Publisher is a running zero-exposed-port *.vpqn service.
// It holds ZERO listening public ports -- it connects strictly outbound via a 3-hop PQ onion circuit.
type Publisher struct {
	cfg      ExposeConfig
	policy   *AccessPolicy
	manifest *ServiceManifest
	circuit  *onion.Circuit
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// Address returns this published service's self-certifying <base32>.vpqn address.
func (p *Publisher) Address() string { return p.cfg.Identity.Address() }

// Manifest returns the signed ServiceManifest advertised to clients.
func (p *Publisher) Manifest() *ServiceManifest { return p.manifest }

// ListeningPorts always returns 0: QuantNet publishers bind zero public listening ports.
func (p *Publisher) ListeningPorts() int { return 0 }

// Expose publishes a local MCP/HTTP/Phase-3 service on QuantNet with ZERO open public ports.
func Expose(ctx context.Context, cfg ExposeConfig) (*Publisher, error) {
	if cfg.Identity == nil {
		return nil, errors.New("expose: Identity is required")
	}
	if len(cfg.Path) < 3 {
		return nil, errors.New("expose: at least 3 relay hops (Entry -> Middle -> Rendezvous) required")
	}
	if cfg.ServiceKind == "" {
		cfg.ServiceKind = KindMCP
	}
	if cfg.Profile == "" {
		if cfg.ServiceKind == KindMCP {
			cfg.Profile = safety.ProfileMCP
		} else {
			cfg.Profile = safety.ProfileTypedAPI
		}
	}
	if cfg.AccessMode == "" {
		cfg.AccessMode = AccessPrivate
	}
	ownerPub := cfg.OwnerPub
	if len(ownerPub) == 0 {
		ownerPub = cfg.Identity.SignPub
	}
	pol, err := NewAccessPolicy(cfg.AccessMode, ownerPub, cfg.Allowlist)
	if err != nil {
		return nil, err
	}
	if cfg.Handler == nil && cfg.TargetURL == "" {
		return nil, errors.New("expose: either Handler or TargetURL must be set")
	}

	// Build outbound 3-hop PQ onion circuit (ZERO listening ports!).
	circ, err := onion.BuildCircuit(ctx, cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("expose: build 3-hop PQ circuit: %w", err)
	}

	desc, err := onion.NewSignedServiceDescriptor(cfg.Identity, string(cfg.AccessMode), cfg.Profile, cfg.Attestation, time.Now())
	if err != nil {
		circ.Close()
		return nil, err
	}
	if err := circ.RegisterService(ctx, desc); err != nil {
		circ.Close()
		return nil, fmt.Errorf("expose: register service: %w", err)
	}

	manifest := SignManifest(cfg.Identity, cfg.ServiceKind, cfg.Profile, cfg.AccessMode, cfg.Tools, time.Now())
	runCtx, cancel := context.WithCancel(context.Background())

	pub := &Publisher{
		cfg:      cfg,
		policy:   pol,
		manifest: manifest,
		circuit:  circ,
		cancel:   cancel,
	}
	pub.wg.Add(1)
	go pub.acceptLoop(runCtx)
	return pub, nil
}

func (p *Publisher) acceptLoop(ctx context.Context) {
	defer p.wg.Done()
	for {
		stream, err := p.circuit.AcceptRendezvousStream(ctx)
		if err != nil {
			return
		}
		p.wg.Add(1)
		go func(st *onion.SplicedStream) {
			defer p.wg.Done()
			p.handleStream(ctx, st)
		}(stream)
	}
}

func (p *Publisher) handleStream(ctx context.Context, st *onion.SplicedStream) {
	defer st.Close()
	e2e, err := onion.AcceptE2ESession(ctx, st, p.cfg.Identity)
	if err != nil {
		return
	}
	defer e2e.Close()

	// Step 1: Access policy challenge-response over the E2E PQ channel.
	ch, err := newAuthChallenge(p.policy.RequiresClientAuth())
	if err != nil {
		return
	}
	chBytes, _ := json.Marshal(ch)
	if err := e2e.Send(chBytes); err != nil {
		return
	}
	respBytes, err := e2e.Recv(ctx)
	if err != nil {
		return
	}
	var ar authResponse
	if err := json.Unmarshal(respBytes, &ar); err != nil {
		return
	}
	if err := p.policy.Authorize(ar.ClientPub, ch.Challenge, ar.Signature); err != nil {
		denied, _ := json.Marshal(Envelope{Status: http.StatusForbidden, Error: err.Error()})
		_ = e2e.Send(denied)
		return
	}

	// Step 2: Send signed ServiceManifest immediately upon authorization!
	manEnv, _ := json.Marshal(Envelope{Status: http.StatusOK, Action: "manifest", Manifest: p.manifest})
	if err := e2e.Send(manEnv); err != nil {
		return
	}

	// Step 3: Serve typed request envelopes over the authenticated E2E PQ session.
	for {
		rawReq, err := e2e.Recv(ctx)
		if err != nil {
			return
		}
		var req Envelope
		if err := json.Unmarshal(rawReq, &req); err != nil {
			errEnv, _ := json.Marshal(Envelope{Status: http.StatusBadRequest, Error: "malformed envelope"})
			_ = e2e.Send(errEnv)
			continue
		}

		if req.Action == "discover_manifest" {
			out, _ := json.Marshal(Envelope{Status: http.StatusOK, Action: "manifest", Manifest: p.manifest})
			_ = e2e.Send(out)
			continue
		}

		// Verify optional Cryptographic Capability Cookie proof-of-possession if attached.
		if req.Cookie != nil {
			if err := VerifyBotCookieProof(p.cfg.Identity, req.Cookie, req.CookieProof, req.RequestNonce, time.Now()); err != nil {
				errEnv, _ := json.Marshal(Envelope{Status: http.StatusUnauthorized, Error: err.Error()})
				_ = e2e.Send(errEnv)
				continue
			}
		}

		// Hosted public ingress safety hash check (if configured on public service; never peeks private meshes!).
		if p.cfg.AccessMode == AccessPublic && p.cfg.SafetyHook != nil && len(req.Payload) > 0 {
			verdict, herr := p.cfg.SafetyHook.CheckMediaHash(ctx, safety.MediaBoundaryMeta{
				Boundary:    "hosted-public-service-ingress",
				ServiceAddr: p.Address(),
				ContentType: req.ContentType,
				ByteLength:  len(req.Payload),
			}, nil, req.Payload)
			if herr != nil || verdict.Blocked {
				errEnv, _ := json.Marshal(Envelope{Status: http.StatusForbidden, Error: "blocked by safety hash gate"})
				_ = e2e.Send(errEnv)
				continue
			}
		}

		resp, herr := p.dispatch(ctx, req)
		if herr != nil {
			resp = Envelope{Status: http.StatusBadGateway, Error: herr.Error()}
		}
		out, _ := json.Marshal(resp)
		if err := e2e.Send(out); err != nil {
			return
		}
	}
}

func (p *Publisher) dispatch(ctx context.Context, req Envelope) (Envelope, error) {
	if p.cfg.Handler != nil {
		return p.cfg.Handler(ctx, req)
	}
	// Proxy to local loopback HTTP/MCP backend.
	method := req.Method
	if method == "" {
		method = http.MethodPost
	}
	target := strings.TrimRight(p.cfg.TargetURL, "/") + "/" + strings.TrimLeft(req.Path, "/")
	if req.Path == "" {
		target = p.cfg.TargetURL
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(req.Payload))
	if err != nil {
		return Envelope{}, err
	}
	if req.ContentType != "" {
		httpReq.Header.Set("Content-Type", req.ContentType)
	} else {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	httpResp, err := (&http.Client{Timeout: 15 * time.Second}).Do(httpReq)
	if err != nil {
		return Envelope{}, err
	}
	defer httpResp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 2<<20))
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{
		Kind:        p.cfg.ServiceKind,
		Status:      httpResp.StatusCode,
		ContentType: httpResp.Header.Get("Content-Type"),
		Payload:     body,
	}, nil
}

// Close tears down the outbound 3-hop circuit and stops serving.
func (p *Publisher) Close() error {
	p.cancel()
	err := p.circuit.Close()
	p.wg.Wait()
	return err
}
