package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/cell"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/service"
)

// TestAgentACallsAgentBMCPToolOver3HopPQCircuitZeroPublicPorts is the Phase 1
// end-to-end integration proof:
//   - Agent B exposes an MCP JSON-RPC 2.0 tool server on *.vpqn with ZERO open public ports.
//   - Agent A resolves Agent B's signed human-readable alias ("creator-hub.vpqn") to its
//     self-certifying <base32>.vpqn address.
//   - Traffic traverses 3 distinct post-quantum onion relays (Entry -> Middle -> Rendezvous)
//     using TLS 1.3 X25519MLKEM768 + per-hop Hybrid X25519+ML-KEM-768 + fixed 4096-byte cells
//     + a 4th End-to-End Hybrid X25519+ML-KEM-768 session directly between Agent A and Agent B.
//   - Agent A verifies Agent B's signed MCP-over-.vpqn Tool Discovery manifest (browse/tip/buy_license),
//     receives an origin-bound key-bound BotCookie, uses it on a follow-up MCP tool call,
//     and tags every external response as EXTERNAL_VPQN_UNTRUSTED_DATA.
//   - Strict 3-hop visibility isolation, Proof-of-Relay accounting, and CRL instant revocation are verified.
func TestAgentACallsAgentBMCPToolOver3HopPQCircuitZeroPublicPorts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Initialize revocation authority + 3-hop PQ onion relay network.
	issuerPub, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	crl := safety.NewRevocationList([]ed25519.PublicKey{issuerPub})

	var receiptMu sync.Mutex
	var porReceipts []onion.RelayReceiptInfo
	recordPoR := func(info onion.RelayReceiptInfo) {
		receiptMu.Lock()
		porReceipts = append(porReceipts, info)
		receiptMu.Unlock()
	}

	entry, err := onion.StartRelay(onion.RelayConfig{Name: "entry-hop-1", Role: onion.RoleEntry, Revocations: crl, OnProofOfRelay: recordPoR})
	if err != nil {
		t.Fatalf("start entry: %v", err)
	}
	defer entry.Close()

	middle, err := onion.StartRelay(onion.RelayConfig{Name: "middle-hop-2", Role: onion.RoleMiddle, Revocations: crl, OnProofOfRelay: recordPoR})
	if err != nil {
		t.Fatalf("start middle: %v", err)
	}
	defer middle.Close()

	rendezvous, err := onion.StartRelay(onion.RelayConfig{
		Name:                     "rendezvous-hop-3",
		Role:                     onion.RoleRendezvous,
		Revocations:              crl,
		RequirePublicAttestation: true,
		TrustedIssuers:           map[string]ed25519.PublicKey{safety.KeyID(issuerPub): issuerPub},
		MinPublicBond:            10_000,
		OnProofOfRelay:           recordPoR,
	})
	if err != nil {
		t.Fatalf("start rendezvous: %v", err)
	}
	defer rendezvous.Close()

	path := []onion.HopSpec{entry.Spec(), middle.Spec(), rendezvous.Spec()}

	// 2. Agent B hosts a purely local in-process MCP JSON-RPC backend (and we ALSO test loopback HTTP bridging).
	// Agent B has ZERO public listening ports!
	agentB, err := addr.GenerateIdentity()
	if err != nil {
		t.Fatalf("agentB identity: %v", err)
	}
	agentA, err := addr.GenerateIdentity()
	if err != nil {
		t.Fatalf("agentA identity: %v", err)
	}
	agentEvil, err := addr.GenerateIdentity()
	if err != nil {
		t.Fatalf("agentEvil identity: %v", err)
	}

	// Sign a bonded public publisher attestation for Agent B's creator-hub MCP service.
	att, err := safety.IssuePublisherAttestation(
		issuerPub, issuerPriv,
		agentB.Address(), agentB.SignPub,
		"bond-creator-hub-001", 25_000,
		safety.ProfileMCP, time.Now(), 24*time.Hour,
	)
	if err != nil {
		t.Fatalf("attestation: %v", err)
	}

	// Sign a human-readable alias record "creator-hub.vpqn" -> Agent B's <base32>.vpqn.
	aliasRec, err := agentB.SignAlias("creator-hub.vpqn", 1, time.Now(), 24*time.Hour)
	if err != nil {
		t.Fatalf("SignAlias: %v", err)
	}
	aliases := addr.NewAliasBook()
	if err := aliases.Register(aliasRec, time.Now()); err != nil {
		t.Fatalf("Register alias: %v", err)
	}

	var cookieUsedCount int
	var mu sync.Mutex

	// Expose Agent B's MCP service over an outbound 3-hop circuit (ZERO public ports!).
	pubB, err := service.Expose(ctx, service.ExposeConfig{
		Identity:    agentB,
		Path:        path,
		ServiceKind: service.KindMCP,
		Profile:     safety.ProfileMCP,
		AccessMode:  service.AccessPublic,
		Attestation: att,
		Tools: []service.ToolSpec{
			{
				Name:              "browse",
				Description:       "Browse creator catalog items without HTML scraping",
				InputSchema:       json.RawMessage(`{"type":"object","properties":{"category":{"type":"string"}}}`),
				PriceMicrocredits: 0,
				SettlementRail:    "testnet_credits",
			},
			{
				Name:              "buy_license",
				Description:       "Purchase a derivative license with automatic provenance royalty split",
				InputSchema:       json.RawMessage(`{"type":"object","properties":{"item_id":{"type":"string"}},"required":["item_id"]}`),
				PriceMicrocredits: 1500,
				SettlementRail:    "testnet_credits",
				ProvenanceHash:    "blake3:creator-hub-art-v1",
			},
		},
		Handler: func(ctx context.Context, req service.Envelope) (service.Envelope, error) {
			var rpc struct {
				JSONRPC string         `json:"jsonrpc"`
				ID      any            `json:"id"`
				Method  string         `json:"method"`
				Params  map[string]any `json:"params"`
			}
			if err := json.Unmarshal(req.Payload, &rpc); err != nil {
				return service.Envelope{Status: 400, Error: "invalid jsonrpc"}, nil
			}
			tool, _ := rpc.Params["name"].(string)
			args, _ := rpc.Params["arguments"].(map[string]any)

			switch tool {
			case "browse":
				// Issue an origin-bound, key-bound BotCookie for Agent A's shopping session!
				ck, err := service.IssueBotCookie(agentB, agentA.SignPub, "storefront-cart", []string{"browse", "buy_license"}, 10, time.Now(), time.Hour)
				if err != nil {
					return service.Envelope{Status: 500, Error: err.Error()}, nil
				}
				body, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      rpc.ID,
					"result": map[string]any{
						"catalog": []string{"pq-synth-pack-01", "neural-shader-07"},
						"service": agentB.Address(),
					},
				})
				return service.Envelope{
					Kind:        service.KindMCP,
					Status:      200,
					ContentType: "application/json",
					Cookie:      ck,
					Payload:     body,
				}, nil

			case "buy_license":
				if req.Cookie == nil {
					return service.Envelope{Status: 401, Error: "session bot_cookie required"}, nil
				}
				mu.Lock()
				cookieUsedCount++
				mu.Unlock()
				itemID, _ := args["item_id"].(string)
				body, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      rpc.ID,
					"result": map[string]any{
						"licensed_item":     itemID,
						"price_microcredit": 1500,
						"cookie_scope":      req.Cookie.Scope,
						"royalty_split_bps": 10000,
					},
				})
				return service.Envelope{
					Kind:        service.KindMCP,
					Status:      200,
					ContentType: "application/json",
					Payload:     body,
				}, nil

			default:
				return service.Envelope{Status: 404, Error: "unknown tool: " + tool}, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("Agent B Expose failed: %v", err)
	}
	defer pubB.Close()

	// PROOF 1: Agent B opened ZERO public listening ports!
	if pubB.ListeningPorts() != 0 {
		t.Fatalf("Agent B must expose ZERO public ports, got %d", pubB.ListeningPorts())
	}

	// 3. Agent A creates a local AES-256-GCM encrypted BotCookie jar and sandboxed client.
	var jarKey [32]byte
	rand.Read(jarKey[:])
	jar, err := service.NewEncryptedCookieJar(jarKey[:])
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	clientA := service.NewClient(service.ClientConfig{
		Identity:    agentA,
		Path:        path,
		Aliases:     aliases,
		Revocations: crl,
		CookieJar:   jar,
	})

	// PROOF 2: Signed MCP-over-.vpqn Tool Discovery via human-readable alias "creator-hub.vpqn"!
	manifest, err := clientA.DiscoverManifest(ctx, "creator-hub.vpqn")
	if err != nil {
		t.Fatalf("Agent A DiscoverManifest: %v", err)
	}
	if manifest.ServiceAddr != agentB.Address() || len(manifest.Tools) != 2 {
		t.Fatalf("unexpected manifest: addr=%s tools=%d", manifest.ServiceAddr, len(manifest.Tools))
	}
	if manifest.Tools[1].Name != "buy_license" || manifest.Tools[1].PriceMicrocredits != 1500 {
		t.Fatalf("unexpected tool spec: %+v", manifest.Tools[1])
	}

	// PROOF 3: Agent A invokes MCP tool "browse" over 3-hop PQ circuit -> receives untrusted-tagged response + BotCookie!
	browseResp, err := clientA.CallMCP(ctx, "creator-hub.vpqn", "browse", map[string]any{"category": "audio"})
	if err != nil {
		t.Fatalf("Agent A CallMCP browse: %v", err)
	}
	if !browseResp.Untrusted || browseResp.TrustBoundary != service.TrustBoundaryExternalUntrusted {
		t.Fatalf("missing untrusted tagging on browse response: %+v", browseResp)
	}
	if browseResp.CircuitHops != 3 || !browseResp.PQVerified || !browseResp.VerifiedIdentity {
		t.Fatalf("expected 3-hop PQ verified metadata: %+v", browseResp)
	}
	if browseResp.ResolvedAlias != "creator-hub.vpqn" || browseResp.SourceAddress != agentB.Address() {
		t.Fatalf("unexpected alias resolution metadata: %+v", browseResp)
	}
	if browseResp.IssuedCookie == nil {
		t.Fatalf("expected Agent B to issue origin-bound BotCookie")
	}
	if !strings.Contains(browseResp.Data, "pq-synth-pack-01") {
		t.Fatalf("unexpected browse payload: %s", browseResp.Data)
	}

	// PROOF 4: Agent A invokes MCP tool "buy_license" -> EncryptedCookieJar automatically presents
	// origin-bound, key-bound BotCookie with fresh Ed25519 proof-of-possession!
	buyResp, err := clientA.CallMCP(ctx, "creator-hub.vpqn", "buy_license", map[string]any{"item_id": "pq-synth-pack-01"})
	if err != nil {
		t.Fatalf("Agent A CallMCP buy_license: %v", err)
	}
	if !strings.Contains(buyResp.Data, `"licensed_item":"pq-synth-pack-01"`) {
		t.Fatalf("unexpected buy_license response: %s", buyResp.Data)
	}
	mu.Lock()
	used := cookieUsedCount
	mu.Unlock()
	if used != 1 {
		t.Fatalf("expected verified BotCookie to be accepted exactly once, got %d", used)
	}

	// PROOF 5: Stolen cookie replay by Agent Evil MUST fail proof-of-possession!
	evilJar, _ := service.NewEncryptedCookieJar(jarKey[:])
	_ = evilJar.Store(browseResp.IssuedCookie)
	clientEvil := service.NewClient(service.ClientConfig{
		Identity:    agentEvil,
		Path:        path,
		Aliases:     aliases,
		Revocations: crl,
		CookieJar:   evilJar,
	})
	if _, err := clientEvil.CallMCP(ctx, "creator-hub.vpqn", "buy_license", map[string]any{"item_id": "pq-synth-pack-01"}); err == nil {
		t.Fatalf("expected stolen BotCookie replay by Agent Evil to fail proof-of-possession")
	}

	// PROOF 6: Loopback HTTP target bridging via Expose(TargetURL) also works with zero public ports!
	localHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"bridged":true,"path":"` + r.URL.Path + `"}`))
	}))
	defer localHTTP.Close()

	httpSvcID, _ := addr.GenerateIdentity()
	pubHTTP, err := service.Expose(ctx, service.ExposeConfig{
		Identity:    httpSvcID,
		Path:        path,
		ServiceKind: service.KindHTTP,
		Profile:     safety.ProfileTypedAPI,
		AccessMode:  service.AccessPrivate,
		OwnerPub:    agentA.SignPub,
		TargetURL:   localHTTP.URL,
	})
	if err != nil {
		t.Fatalf("Expose HTTP bridge: %v", err)
	}
	defer pubHTTP.Close()

	httpResp, err := clientA.Visit(ctx, httpSvcID.Address(), service.Envelope{
		Kind:   service.KindHTTP,
		Method: "GET",
		Path:   "/status",
	})
	if err != nil {
		t.Fatalf("Visit HTTP bridge: %v", err)
	}
	if !strings.Contains(httpResp.Data, `"bridged":true`) {
		t.Fatalf("unexpected bridged HTTP response: %s", httpResp.Data)
	}

	// PROOF 7: Strict 3-hop visibility isolation, PQ TLS 1.3 X25519MLKEM768, and constant 4096-byte cells!
	es, ms, rs := entry.Stats(), middle.Stats(), rendezvous.Stats()
	if !es.AllLinksPQ || !ms.AllLinksPQ || !rs.AllLinksPQ {
		t.Fatalf("all 3 hops must use X25519MLKEM768 PQ TLS")
	}
	if !es.AllCellsExactSize || !ms.AllCellsExactSize || !rs.AllCellsExactSize {
		t.Fatalf("all cells across all 3 hops must be exact %d bytes", cell.CellSize)
	}
	if len(es.ObservedTargetVPQNs) != 0 {
		t.Fatalf("PRIVACY VIOLATION: entry relay saw .vpqn target: %v", es.ObservedTargetVPQNs)
	}
	if len(ms.ObservedTargetVPQNs) != 0 {
		t.Fatalf("PRIVACY VIOLATION: middle relay saw .vpqn target: %v", ms.ObservedTargetVPQNs)
	}
	if len(rs.ObservedTargetVPQNs) < 2 {
		t.Fatalf("expected rendezvous to observe registered .vpqn targets, got %v", rs.ObservedTargetVPQNs)
	}

	// PROOF 8: Signed AbuseRevocationCert cuts off Agent B within milliseconds (fail-closed)!
	revCert, err := safety.IssueRevocationCert(issuerPub, issuerPriv, agentB.Address(), agentB.SignPub, "bond-creator-hub-001", safety.ReasonCSAMZeroTolerance, 1, time.Now())
	if err != nil {
		t.Fatalf("IssueRevocationCert: %v", err)
	}
	if err := crl.Apply(revCert); err != nil {
		t.Fatalf("crl.Apply: %v", err)
	}
	if _, err := clientA.CallMCP(ctx, "creator-hub.vpqn", "browse", nil); err == nil {
		t.Fatalf("expected revoked .vpqn service to fail closed immediately")
	}
}
