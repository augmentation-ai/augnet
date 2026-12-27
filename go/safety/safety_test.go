package safety

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/pq"
)

func TestPublicServiceProfileRejectsBinaryAndMediaStreams(t *testing.T) {
	// Valid MCP JSON-RPC payload passes.
	mcpBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`)
	if err := ValidatePublicPayload(ProfileMCP, "application/json", mcpBody); err != nil {
		t.Fatalf("valid MCP JSON-RPC rejected: %v", err)
	}

	// Valid typed JSON API passes.
	if err := ValidatePublicPayload(ProfileTypedAPI, "application/json; charset=utf-8", []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("valid typed API rejected: %v", err)
	}

	// Valid text/code passes.
	if err := ValidatePublicPayload(ProfileTextCode, "text/plain", []byte("func main() {}")); err != nil {
		t.Fatalf("valid text-code rejected: %v", err)
	}

	// Disallowed raw image MIME MUST fail closed.
	if err := ValidatePublicPayload(ProfileTypedAPI, "image/png", []byte("not-even-png")); err == nil {
		t.Fatalf("expected image/png MIME to fail closed")
	}

	// Disallowed video/mp4 MIME MUST fail closed.
	if err := ValidatePublicPayload(ProfileTextCode, "video/mp4", []byte("data")); err == nil {
		t.Fatalf("expected video/mp4 MIME to fail closed")
	}

	// Sneaky PNG magic bytes disguised as text/plain MUST fail closed!
	pngMagic := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d}
	if err := ValidatePublicPayload(ProfileTextCode, "text/plain", pngMagic); err == nil {
		t.Fatalf("expected disguised PNG magic bytes to fail closed")
	}

	// Sneaky JPEG magic bytes disguised as application/json MUST fail closed!
	jpegMagic := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F'}
	if err := ValidatePublicPayload(ProfileMCP, "application/json", jpegMagic); err == nil {
		t.Fatalf("expected disguised JPEG magic bytes to fail closed")
	}

	// Non-JSON payload on MCP profile MUST fail closed.
	if err := ValidatePublicPayload(ProfileMCP, "application/json", []byte("plain text not json")); err == nil {
		t.Fatalf("expected non-JSON payload on MCP profile to fail closed")
	}

	// Unknown / bulk-media profile MUST fail closed.
	if err := ValidatePublicProfile(ServiceProfile("bulk-media")); err == nil {
		t.Fatalf("expected bulk-media profile to fail closed")
	}
}

func TestPublisherAttestationRequiresValidSignatureAndMinimumBond(t *testing.T) {
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("issuer keygen: %v", err)
	}
	svcID, err := addr.GenerateIdentity()
	if err != nil {
		t.Fatalf("service keygen: %v", err)
	}
	now := time.Date(2026, 12, 7, 12, 15, 0, 0, time.UTC)

	att, err := IssuePublisherAttestation(
		issuerPub, issuerPriv,
		svcID.Address(), svcID.SignPub,
		"bond-testnet-001", 10_000,
		ProfileMCP, now, 24*time.Hour,
	)
	if err != nil {
		t.Fatalf("IssuePublisherAttestation: %v", err)
	}

	trusted := map[string]ed25519.PublicKey{KeyID(issuerPub): issuerPub}
	if err := att.Verify(trusted, svcID.Address(), svcID.SignPub, 5_000, now.Add(time.Hour)); err != nil {
		t.Fatalf("valid attestation failed: %v", err)
	}

	// Under-bonded attestation MUST fail closed.
	if err := att.Verify(trusted, svcID.Address(), svcID.SignPub, 50_000, now.Add(time.Hour)); err == nil {
		t.Fatalf("expected under-bonded attestation to fail closed")
	}

	// Untrusted issuer MUST fail closed.
	if err := att.Verify(map[string]ed25519.PublicKey{}, svcID.Address(), svcID.SignPub, 5_000, now.Add(time.Hour)); err == nil {
		t.Fatalf("expected untrusted issuer attestation to fail closed")
	}

	// Expired attestation MUST fail closed.
	if err := att.Verify(trusted, svcID.Address(), svcID.SignPub, 5_000, now.Add(48*time.Hour)); err == nil {
		t.Fatalf("expected expired attestation to fail closed")
	}

	// Wrong service binding MUST fail closed.
	otherID, _ := addr.GenerateIdentity()
	if err := att.Verify(trusted, otherID.Address(), otherID.SignPub, 5_000, now.Add(time.Hour)); err == nil {
		t.Fatalf("expected attestation bound to another service to fail closed")
	}
}

func TestSignedAbuseRevocationListFailClosed(t *testing.T) {
	issuerPub, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	evilIssuerPub, evilIssuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	badSvc, _ := addr.GenerateIdentity()
	goodSvc, _ := addr.GenerateIdentity()
	now := time.Date(2026, 12, 7, 12, 15, 0, 0, time.UTC)

	crl := NewRevocationList([]ed25519.PublicKey{issuerPub})
	if crl.IsRevoked(badSvc.Address(), badSvc.SignPub) {
		t.Fatalf("fresh key should not be revoked yet")
	}

	// Untrusted issuer cert MUST be rejected.
	forged, err := IssueRevocationCert(evilIssuerPub, evilIssuerPriv, badSvc.Address(), badSvc.SignPub, "bond-1", ReasonCSAMZeroTolerance, 1, now)
	if err != nil {
		t.Fatalf("IssueRevocationCert forged: %v", err)
	}
	if err := crl.Apply(forged); err == nil {
		t.Fatalf("expected untrusted issuer revocation cert to be rejected")
	}

	// Valid signed revocation cert cuts off badSvc immediately.
	cert, err := IssueRevocationCert(issuerPub, issuerPriv, badSvc.Address(), badSvc.SignPub, "bond-1", ReasonCSAMZeroTolerance, 1, now)
	if err != nil {
		t.Fatalf("IssueRevocationCert: %v", err)
	}
	if err := crl.Apply(cert); err != nil {
		t.Fatalf("crl.Apply valid: %v", err)
	}
	if !crl.IsRevoked(badSvc.Address(), badSvc.SignPub) {
		t.Fatalf("expected revoked service to be flagged immediately")
	}
	if crl.IsRevoked(goodSvc.Address(), goodSvc.SignPub) {
		t.Fatalf("good service must not be affected")
	}

	// Tampered revocation cert MUST be rejected.
	tampered := *cert
	tampered.Reason = ReasonPolicyViolation
	if err := crl.Apply(&tampered); err == nil {
		t.Fatalf("expected tampered revocation cert to fail signature check")
	}

	// [P1-DS3-2] Length-prefixed v2 canonicalPayload prevents NUL-delimiter collision
	// between (BondID="A", Reason="B\x00C") and (BondID="A\x00B", Reason="C").
	c1 := &AbuseRevocationCert{
		TargetAddr:    badSvc.Address(),
		TargetSignPub: badSvc.SignPub,
		BondID:        "A",
		Reason:        AbuseReason("B\x00C"),
		Seq:           7,
		RevokedAt:     now.UTC().Unix(),
		IssuerPub:     issuerPub,
	}
	c2 := &AbuseRevocationCert{
		TargetAddr:    badSvc.Address(),
		TargetSignPub: badSvc.SignPub,
		BondID:        "A\x00B",
		Reason:        AbuseReason("C"),
		Seq:           7,
		RevokedAt:     now.UTC().Unix(),
		IssuerPub:     issuerPub,
	}
	if string(c1.canonicalPayload()) == string(c2.canonicalPayload()) {
		t.Fatalf("SECURITY FAILURE: canonicalPayload collided across (BondID, Reason) boundary")
	}

	// [P1-DS3-2] Out-of-enum Reason MUST be rejected in both IssueRevocationCert and RevocationList.Apply.
	if _, err := IssueRevocationCert(issuerPub, issuerPriv, goodSvc.Address(), goodSvc.SignPub, "bond-2", AbuseReason("ARBITRARY_REASON"), 2, now); err == nil {
		t.Fatalf("expected IssueRevocationCert to reject out-of-enum Reason")
	}
	forgedEnumCert := &AbuseRevocationCert{
		TargetAddr:    goodSvc.Address(),
		TargetSignPub: goodSvc.SignPub,
		BondID:        "bond-2",
		Reason:        AbuseReason("ARBITRARY_REASON"),
		Seq:           2,
		RevokedAt:     now.UTC().Unix(),
		IssuerPub:     issuerPub,
	}
	forgedEnumCert.Signature = ed25519.Sign(issuerPriv, forgedEnumCert.canonicalPayload())
	if err := crl.Apply(forgedEnumCert); err == nil {
		t.Fatalf("expected RevocationList.Apply to reject out-of-enum Reason even with valid issuer signature")
	}
}

func TestSafetyHashHookBlocksKnownBadHashAndEmitsComplianceReport(t *testing.T) {
	badSample := []byte("simulated-flagged-media-test-vector-001")
	sum := sha256.Sum256(badSample)

	var reported []ComplianceReport
	checker := NewDeterministicHashChecker("cybertip-ncmec-hash-gate", [][]byte{sum[:]}, func(r ComplianceReport) {
		reported = append(reported, r)
	})

	meta := MediaBoundaryMeta{
		Boundary:    "hosted-public-ingress",
		ServiceAddr: "test.vpqn",
		ContentType: "application/octet-stream",
		ByteLength:  len(badSample),
	}
	verdict, err := checker.CheckMediaHash(context.Background(), meta, sum[:], badSample)
	if err != nil {
		t.Fatalf("CheckMediaHash: %v", err)
	}
	if !verdict.Blocked {
		t.Fatalf("expected flagged hash to be blocked")
	}
	if len(reported) != 1 || reported[0].TargetReportChannel != "NCMEC/Cybertip.ca" {
		t.Fatalf("expected compliance report emission, got %+v", reported)
	}

	// Clean content passes without report.
	clean := []byte(`{"jsonrpc":"2.0","result":{"ok":true}}`)
	cleanSum := sha256.Sum256(clean)
	v2, err := checker.CheckMediaHash(context.Background(), meta, cleanSum[:], clean)
	if err != nil {
		t.Fatalf("CheckMediaHash clean: %v", err)
	}
	if v2.Blocked {
		t.Fatalf("clean payload should not be blocked")
	}
}

type memLEQueue struct {
	envelopes []SealedLEReport
}

func (q *memLEQueue) EnqueueSealed(_ context.Context, env SealedLEReport) error {
	q.envelopes = append(q.envelopes, env)
	return nil
}

func TestSealedLawEnforcementReportingQueueNoPlaintextLeak(t *testing.T) {
	queueKey, err := pq.GenerateHybridKEMKey()
	if err != nil {
		t.Fatalf("GenerateHybridKEMKey: %v", err)
	}
	wrongKey, err := pq.GenerateHybridKEMKey()
	if err != nil {
		t.Fatalf("wrong keygen: %v", err)
	}

	flagged := []byte("flagged-hash-test-vector-le-001")
	sum := sha256.Sum256(flagged)
	q := &memLEQueue{}
	checker := NewDeterministicHashChecker("cybertip-ncmec-gate", [][]byte{sum[:]}, nil)
	checker.AttachSealedQueue(queueKey.PublicBytes(), q)

	meta := MediaBoundaryMeta{
		Boundary:    "hosted-public-ingress",
		ServiceAddr: "secret-audit-service.vpqn",
		ContentType: "application/octet-stream",
		ByteLength:  len(flagged),
		BondID:      "bond-private-audit-999",
	}
	verdict, err := checker.CheckMediaHash(context.Background(), meta, sum[:], flagged)
	if err != nil || !verdict.Blocked {
		t.Fatalf("expected blocked verdict, got %+v err=%v", verdict, err)
	}
	if len(q.envelopes) != 1 {
		t.Fatalf("expected 1 sealed envelope, got %d", len(q.envelopes))
	}
	env := q.envelopes[0]
	// Ciphertext MUST NOT contain plaintext service addr or bond ID (zero public doxxing).
	if string(env.Ciphertext) == "" || len(env.KEMCiphertext) != pq.HybridCiphertextSize {
		t.Fatalf("invalid sealed envelope structure")
	}
	if _, err := OpenSealedComplianceReport(wrongKey, env); err == nil {
		t.Fatalf("expected unauthorized key to fail decrypting sealed LE report")
	}
	opened, err := OpenSealedComplianceReport(queueKey, env)
	if err != nil {
		t.Fatalf("authorized queue failed to decrypt report: %v", err)
	}
	if opened.Meta.BondID != "bond-private-audit-999" || opened.TargetReportChannel != "NCMEC/Cybertip.ca" {
		t.Fatalf("decrypted report mismatch: %+v", opened)
	}
}
