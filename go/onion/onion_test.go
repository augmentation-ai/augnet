package onion

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/cell"
	"github.com/augmentation-ai/augnet/pq"
	"github.com/augmentation-ai/augnet/safety"
)

func TestOnionLayerWrapPeelThreeHops(t *testing.T) {
	secrets := make([][]byte, 3)
	for i := range secrets {
		secrets[i] = make([]byte, 32)
		rand.Read(secrets[i])
	}
	clientHops := make([]*HopCrypto, 3)
	relayHops := make([]*HopCrypto, 3)
	for i := range 3 {
		var err error
		clientHops[i], err = NewHopCrypto(secrets[i])
		if err != nil {
			t.Fatalf("NewHopCrypto client %d: %v", i, err)
		}
		relayHops[i], err = NewHopCrypto(secrets[i])
		if err != nil {
			t.Fatalf("NewHopCrypto relay %d: %v", i, err)
		}
	}

	payload := []byte("secret-post-quantum-onion-payload")
	body, err := PackRelayPlaintext(RelayStreamData, 7, payload, clientHops[2].fwdMACKey, clientHops[2].fwdSeq)
	if err != nil {
		t.Fatalf("PackRelayPlaintext: %v", err)
	}
	// Wrap in reverse order: H3 -> H2 -> H1.
	for i := 2; i >= 0; i-- {
		body = clientHops[i].WrapForward(body)
	}

	// Relay 1 peels layer 1: MUST NOT recognize payload!
	body = relayHops[0].PeelForward(body)
	if _, ok := TryUnpackRelayPlaintext(body, relayHops[0].fwdMACKey, relayHops[0].fwdSeq-1); ok {
		t.Fatalf("hop 1 unexpectedly recognized hop 3 cell")
	}
	if bytes.Contains(body[:], payload) {
		t.Fatalf("plaintext leaked after hop 1 peel")
	}

	// Relay 2 peels layer 2: MUST NOT recognize payload!
	body = relayHops[1].PeelForward(body)
	if _, ok := TryUnpackRelayPlaintext(body, relayHops[1].fwdMACKey, relayHops[1].fwdSeq-1); ok {
		t.Fatalf("hop 2 unexpectedly recognized hop 3 cell")
	}
	if bytes.Contains(body[:], payload) {
		t.Fatalf("plaintext leaked after hop 2 peel")
	}

	// Relay 3 peels layer 3: MUST recognize & authenticate!
	body = relayHops[2].PeelForward(body)
	msg, ok := TryUnpackRelayPlaintext(body, relayHops[2].fwdMACKey, relayHops[2].fwdSeq-1)
	if !ok {
		t.Fatalf("hop 3 failed to recognize and authenticate cell")
	}
	if msg.Cmd != RelayStreamData || msg.StreamID != 7 || !bytes.Equal(msg.Payload, payload) {
		t.Fatalf("unpacked mismatch: cmd=%v stream=%d payload=%q", msg.Cmd, msg.StreamID, msg.Payload)
	}
}

func TestThreeHopCircuitVisibilityIsolationAndPQEnforcement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Spin up 3 relays: Entry, Middle, Rendezvous.
	entry, err := StartRelay(RelayConfig{Name: "entry-1", Role: RoleEntry})
	if err != nil {
		t.Fatalf("start entry: %v", err)
	}
	defer entry.Close()

	middle, err := StartRelay(RelayConfig{Name: "middle-1", Role: RoleMiddle})
	if err != nil {
		t.Fatalf("start middle: %v", err)
	}
	defer middle.Close()

	rv, err := StartRelay(RelayConfig{Name: "rendezvous-1", Role: RoleRendezvous})
	if err != nil {
		t.Fatalf("start rendezvous: %v", err)
	}
	defer rv.Close()

	// Verify classical-only TLS is rejected by entry relay.
	classicalConn, err := tls.Dial("tcp", entry.Addr(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
		InsecureSkipVerify: true,
	})
	if err == nil {
		classicalConn.Close()
		t.Fatalf("expected entry relay to refuse classical-only TLS")
	}

	// Service B builds its own 3-hop outbound circuit (ZERO open listening ports on B!) and registers *.vpqn.
	svcID, err := addr.GenerateIdentity()
	if err != nil {
		t.Fatalf("svc identity: %v", err)
	}
	path := []HopSpec{entry.Spec(), middle.Spec(), rv.Spec()}
	svcCirc, err := BuildCircuit(ctx, path)
	if err != nil {
		t.Fatalf("service BuildCircuit: %v", err)
	}
	defer svcCirc.Close()

	desc, err := NewSignedServiceDescriptor(svcID, "private", safety.ProfileMCP, nil, time.Now())
	if err != nil {
		t.Fatalf("descriptor: %v", err)
	}
	if err := svcCirc.RegisterService(ctx, desc); err != nil {
		t.Fatalf("RegisterService: %v", err)
	}

	// Client A builds a 3-hop circuit and sends cover padding + joins Service B's *.vpqn address.
	cliCirc, err := BuildCircuit(ctx, path)
	if err != nil {
		t.Fatalf("client BuildCircuit: %v", err)
	}
	defer cliCirc.Close()
	if err := cliCirc.SendPadding(); err != nil {
		t.Fatalf("SendPadding: %v", err)
	}

	svcStreamCh := make(chan *SplicedStream, 1)
	go func() {
		st, err := svcCirc.AcceptRendezvousStream(ctx)
		if err == nil {
			svcStreamCh <- st
		}
	}()

	cliStream, gotDesc, err := cliCirc.JoinService(ctx, svcID.Address())
	if err != nil {
		t.Fatalf("JoinService: %v", err)
	}
	if gotDesc.ServiceAddr != svcID.Address() {
		t.Fatalf("got desc addr %q, want %q", gotDesc.ServiceAddr, svcID.Address())
	}
	svcStream := <-svcStreamCh

	// E2E PQ handshake over the spliced rendezvous stream!
	e2eErrCh := make(chan error, 1)
	var srvE2E *E2ESession
	go func() {
		var err error
		srvE2E, err = AcceptE2ESession(ctx, svcStream, svcID)
		e2eErrCh <- err
	}()

	cliE2E, err := DialE2ESession(ctx, cliStream, gotDesc)
	if err != nil {
		t.Fatalf("DialE2ESession: %v", err)
	}
	if err := <-e2eErrCh; err != nil {
		t.Fatalf("AcceptE2ESession: %v", err)
	}

	// Exchange application frames E2E through all 3 hops!
	wantReq := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if err := cliE2E.Send(wantReq); err != nil {
		t.Fatalf("cliE2E.Send: %v", err)
	}
	gotReq, err := srvE2E.Recv(ctx)
	if err != nil {
		t.Fatalf("srvE2E.Recv: %v", err)
	}
	if !bytes.Equal(gotReq, wantReq) {
		t.Fatalf("got req %q, want %q", gotReq, wantReq)
	}

	wantResp := []byte(`{"jsonrpc":"2.0","id":1,"result":{"pong":true}}`)
	if err := srvE2E.Send(wantResp); err != nil {
		t.Fatalf("srvE2E.Send: %v", err)
	}
	gotResp, err := cliE2E.Recv(ctx)
	if err != nil {
		t.Fatalf("cliE2E.Recv: %v", err)
	}
	if !bytes.Equal(gotResp, wantResp) {
		t.Fatalf("got resp %q, want %q", gotResp, wantResp)
	}

	// Assert strict 3-hop visibility isolation & constant 4096-byte wire cells & PQ TLS!
	es := entry.Stats()
	ms := middle.Stats()
	rs := rv.Stats()

	if !es.AllLinksPQ || !ms.AllLinksPQ || !rs.AllLinksPQ {
		t.Fatalf("expected AllLinksPQ=true on all relays: entry=%v middle=%v rv=%v", es.AllLinksPQ, ms.AllLinksPQ, rs.AllLinksPQ)
	}
	if !es.AllCellsExactSize || !ms.AllCellsExactSize || !rs.AllCellsExactSize {
		t.Fatalf("expected AllCellsExactSize=true (%d bytes) on all relays", cell.CellSize)
	}
	if len(es.ObservedTargetVPQNs) != 0 {
		t.Fatalf("PRIVACY VIOLATION: entry relay saw target .vpqn addresses: %v", es.ObservedTargetVPQNs)
	}
	if len(ms.ObservedTargetVPQNs) != 0 {
		t.Fatalf("PRIVACY VIOLATION: middle relay saw target .vpqn addresses: %v", ms.ObservedTargetVPQNs)
	}
	if len(rs.ObservedTargetVPQNs) == 0 || rs.ObservedTargetVPQNs[0] != svcID.Address() {
		t.Fatalf("expected rendezvous to observe only target .vpqn %q, got %v", svcID.Address(), rs.ObservedTargetVPQNs)
	}
	if es.CellsRelayed == 0 || ms.CellsRelayed == 0 || rs.CellsRelayed == 0 {
		t.Fatalf("expected non-zero relayed cells on all 3 hops: entry=%d middle=%d rv=%d", es.CellsRelayed, ms.CellsRelayed, rs.CellsRelayed)
	}
}

func TestRelayRejectsRevokedKeyAndUnattestedPublicPublisher(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	issuerPub, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	crl := safety.NewRevocationList([]ed25519.PublicKey{issuerPub})

	entry, _ := StartRelay(RelayConfig{Name: "entry", Role: RoleEntry, Revocations: crl})
	defer entry.Close()
	middle, _ := StartRelay(RelayConfig{Name: "middle", Role: RoleMiddle, Revocations: crl})
	defer middle.Close()
	rv, _ := StartRelay(RelayConfig{
		Name:                     "rv-hosted",
		Role:                     RoleRendezvous,
		Revocations:              crl,
		RequirePublicAttestation: true,
		TrustedIssuers:           map[string]ed25519.PublicKey{safety.KeyID(issuerPub): issuerPub},
		MinPublicBond:            10_000,
	})
	defer rv.Close()

	path := []HopSpec{entry.Spec(), middle.Spec(), rv.Spec()}
	badID, _ := addr.GenerateIdentity()

	// 1. Unattested PUBLIC service MUST fail closed on hosted relay!
	circ1, err := BuildCircuit(ctx, path)
	if err != nil {
		t.Fatalf("BuildCircuit 1: %v", err)
	}
	defer circ1.Close()
	unattestedDesc, _ := NewSignedServiceDescriptor(badID, "public", safety.ProfileMCP, nil, time.Now())
	if err := circ1.RegisterService(ctx, unattestedDesc); err == nil {
		t.Fatalf("expected unattested public service registration to fail closed")
	}

	// 2. Properly bonded & attested PUBLIC service succeeds.
	att, err := safety.IssuePublisherAttestation(
		issuerPub, issuerPriv,
		badID.Address(), badID.SignPub,
		"bond-001", 25_000, safety.ProfileMCP, time.Now(), time.Hour,
	)
	if err != nil {
		t.Fatalf("IssuePublisherAttestation: %v", err)
	}
	attestedDesc, err := NewSignedServiceDescriptor(badID, "public", safety.ProfileMCP, att, time.Now())
	if err != nil {
		t.Fatalf("attested descriptor: %v", err)
	}
	if err := circ1.RegisterService(ctx, attestedDesc); err != nil {
		t.Fatalf("attested public service registration failed: %v", err)
	}

	// 3. Apply signed AbuseRevocationCert -> active registration is immediately cut off AND joins fail closed!
	revCert, err := safety.IssueRevocationCert(issuerPub, issuerPriv, badID.Address(), badID.SignPub, "bond-001", safety.ReasonCSAMZeroTolerance, 1, time.Now())
	if err != nil {
		t.Fatalf("IssueRevocationCert: %v", err)
	}
	if err := crl.Apply(revCert); err != nil {
		t.Fatalf("crl.Apply: %v", err)
	}

	cliCirc, err := BuildCircuit(ctx, path)
	if err != nil {
		t.Fatalf("BuildCircuit client: %v", err)
	}
	defer cliCirc.Close()
	if _, _, err := cliCirc.JoinService(ctx, badID.Address()); err == nil {
		t.Fatalf("expected JoinService to revoked .vpqn address to fail closed")
	}

	// Re-registering the revoked key MUST also fail closed.
	circ2, err := BuildCircuit(ctx, path)
	if err != nil {
		t.Fatalf("BuildCircuit 2: %v", err)
	}
	defer circ2.Close()
	if err := circ2.RegisterService(ctx, attestedDesc); err == nil {
		t.Fatalf("expected re-registration of revoked .vpqn address to fail closed")
	}
	_ = pq.PQRequire
}

func TestHandleExtendPQRejectsMissingPinUnspecifiedIPAllowlistAndBoundsTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	allowedMiddle, err := StartRelay(RelayConfig{Name: "allowed-middle", Role: RoleMiddle})
	if err != nil {
		t.Fatalf("start allowedMiddle: %v", err)
	}
	defer allowedMiddle.Close()

	blockedMiddle, err := StartRelay(RelayConfig{Name: "blocked-middle", Role: RoleMiddle})
	if err != nil {
		t.Fatalf("start blockedMiddle: %v", err)
	}
	defer blockedMiddle.Close()

	// Stall listener that accepts TCP but never completes TLS handshake (tests DialTimeout).
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stall listen: %v", err)
	}
	defer stallLn.Close()
	go func() {
		for {
			c, err := stallLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(5 * time.Second)
			}(c)
		}
	}()

	entry, err := StartRelay(RelayConfig{
		Name:            "entry-strict",
		Role:            RoleEntry,
		DialTimeout:     250 * time.Millisecond,
		AllowedNextHops: []string{allowedMiddle.Addr(), stallLn.Addr().String()},
	})
	if err != nil {
		t.Fatalf("start entry-strict: %v", err)
	}
	defer entry.Close()

	// 1. Missing/empty NextCertPin MUST fail closed.
	badPinSpec := allowedMiddle.Spec()
	badPinSpec.CertPin = ""
	if _, err := BuildCircuit(ctx, []HopSpec{entry.Spec(), badPinSpec}); err == nil {
		t.Fatalf("expected empty NextCertPin to fail closed")
	}

	// 2. Unspecified IP (0.0.0.0) MUST fail closed.
	unspec := allowedMiddle.Spec()
	_, port, _ := net.SplitHostPort(allowedMiddle.Addr())
	unspec.Addr = net.JoinHostPort("0.0.0.0", port)
	if _, err := BuildCircuit(ctx, []HopSpec{entry.Spec(), unspec}); err == nil {
		t.Fatalf("expected unspecified IP 0.0.0.0 next hop to fail closed")
	}

	// 3. Next hop outside AllowedNextHops MUST fail closed.
	if _, err := BuildCircuit(ctx, []HopSpec{entry.Spec(), blockedMiddle.Spec()}); err == nil {
		t.Fatalf("expected disallowed next hop outside AllowedNextHops to fail closed")
	}

	// 4. Stalled TCP server MUST fail within bounded DialTimeout (not hang forever).
	stallSpec := allowedMiddle.Spec()
	stallSpec.Addr = stallLn.Addr().String()
	start := time.Now()
	if _, err := BuildCircuit(ctx, []HopSpec{entry.Spec(), stallSpec}); err == nil {
		t.Fatalf("expected stalled next hop to time out and fail")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("handleExtendPQ did not bound dial/handshake timeout: took %v", elapsed)
	}

	// 5. Positive control: valid pinned allowed next hop succeeds.
	okCirc, err := BuildCircuit(ctx, []HopSpec{entry.Spec(), allowedMiddle.Spec()})
	if err != nil {
		t.Fatalf("expected valid pinned allowed next hop to succeed: %v", err)
	}
	okCirc.Close()
}

func TestPerCircuitProofOfRelayIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var mu sync.Mutex
	receipts := map[uint32]RelayReceiptInfo{}
	doneCh := make(chan struct{}, 2)

	entry, err := StartRelay(RelayConfig{
		Name: "entry-por",
		Role: RoleEntry,
		OnProofOfRelay: func(info RelayReceiptInfo) {
			mu.Lock()
			receipts[info.CircuitID] = info
			mu.Unlock()
			doneCh <- struct{}{}
		},
	})
	if err != nil {
		t.Fatalf("start entry-por: %v", err)
	}
	defer entry.Close()

	middle, _ := StartRelay(RelayConfig{Name: "mid-por", Role: RoleMiddle})
	defer middle.Close()
	rv, _ := StartRelay(RelayConfig{Name: "rv-por", Role: RoleRendezvous})
	defer rv.Close()
	path := []HopSpec{entry.Spec(), middle.Spec(), rv.Spec()}

	cHeavy, err := BuildCircuit(ctx, path)
	if err != nil {
		t.Fatalf("cHeavy: %v", err)
	}
	cLight, err := BuildCircuit(ctx, path)
	if err != nil {
		t.Fatalf("cLight: %v", err)
	}

	// Send 15 extra relay cells on cHeavy only (registering/joining or error probes) while cLight sends 0 extra.
	for range 15 {
		_ = cHeavy.sendRelayToHop(0, RelayError, 0, []byte("noop"))
	}
	time.Sleep(50 * time.Millisecond)

	heavyCID := cHeavy.circuitID
	lightCID := cLight.circuitID
	cHeavy.Close()
	cLight.Close()

	for range 2 {
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for per-circuit OnProofOfRelay callbacks")
		}
	}

	mu.Lock()
	defer mu.Unlock()
	rHeavy := receipts[heavyCID]
	rLight := receipts[lightCID]
	if rHeavy.CellsRelayed <= rLight.CellsRelayed+10 {
		t.Fatalf("expected heavy circuit cells (%d) >> light circuit cells (%d)", rHeavy.CellsRelayed, rLight.CellsRelayed)
	}
	if rHeavy.BytesRelayed != rHeavy.CellsRelayed*uint64(cell.CellSize) ||
		rLight.BytesRelayed != rLight.CellsRelayed*uint64(cell.CellSize) {
		t.Fatalf("BytesRelayed mismatch: heavy=%+v light=%+v", rHeavy, rLight)
	}
	// Light circuit MUST NOT inherit global relay counter (must be strictly less than total relay cells).
	if rLight.CellsRelayed >= entry.Stats().CellsRelayed {
		t.Fatalf("light circuit leaked global relay cells: circuit=%d relayTotal=%d", rLight.CellsRelayed, entry.Stats().CellsRelayed)
	}
}
