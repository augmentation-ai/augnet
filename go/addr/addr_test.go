package addr

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"
)

func TestSelfCertifyingAddressDerivationAndVerification(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	a := id.Address()
	if !strings.HasSuffix(a, Suffix) {
		t.Fatalf("address %q missing %s suffix", a, Suffix)
	}
	if err := ValidateSyntax(a); err != nil {
		t.Fatalf("ValidateSyntax(%q): %v", a, err)
	}
	// Deterministic derivation from public keys alone.
	derived, err := DeriveAddress(id.SignPub, id.KEMPubBytes())
	if err != nil {
		t.Fatalf("DeriveAddress: %v", err)
	}
	if derived != a {
		t.Fatalf("derived %q != %q", derived, a)
	}
	if err := VerifyBinding(a, id.SignPub, id.KEMPubBytes()); err != nil {
		t.Fatalf("VerifyBinding: %v", err)
	}

	// Tampering a single character in the base32 label MUST fail checksum / syntax validation.
	badChar := "a"
	if a[0] == 'a' {
		badChar = "b"
	}
	tampered := badChar + a[1:]
	if err := ValidateSyntax(tampered); err == nil {
		t.Fatalf("expected checksum mismatch on tampered address %q", tampered)
	}

	// Another identity cannot claim this address.
	id2, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity 2: %v", err)
	}
	if err := VerifyBinding(a, id2.SignPub, id2.KEMPubBytes()); err == nil {
		t.Fatalf("expected VerifyBinding to reject wrong identity keys")
	}
}

func TestSignedAliasRecordLifecycle(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	rec, err := id.SignAlias("agent-weather.vpqn", 1, now, 24*time.Hour)
	if err != nil {
		t.Fatalf("SignAlias: %v", err)
	}
	if err := rec.Verify(now.Add(time.Hour)); err != nil {
		t.Fatalf("Verify valid alias: %v", err)
	}

	// Expired record must fail.
	if err := rec.Verify(now.Add(25 * time.Hour)); err == nil {
		t.Fatalf("expected expired alias record to fail verification")
	}

	// Tampered target address must fail.
	tampered := *rec
	tampered.Target = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.vpqn"
	if err := tampered.Verify(now.Add(time.Hour)); err == nil {
		t.Fatalf("expected tampered target to fail verification")
	}

	// Tampered signature must fail.
	tamperedSig := *rec
	tamperedSig.Signature = append([]byte(nil), rec.Signature...)
	tamperedSig.Signature[0] ^= 0x01
	if err := tamperedSig.Verify(now.Add(time.Hour)); err == nil {
		t.Fatalf("expected tampered signature to fail verification")
	}

	// Spoofed key (different Ed25519 pubkey) must fail self-certifying binding.
	otherPub, otherPriv, _ := ed25519.GenerateKey(nil)
	spoof := *rec
	spoof.SignPub = otherPub
	spoof.Signature = ed25519.Sign(otherPriv, spoof.canonicalPayload())
	if err := spoof.Verify(now.Add(time.Hour)); err == nil {
		t.Fatalf("expected spoofed key to fail self-certifying target binding")
	}
}
