package safety

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/augmentation-ai/augnet/addr"
)

// KeyID returns the short deterministic hex identifier of an Ed25519 public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// PublisherAttestation is a cryptographically signed attestation + revocable bond reference
// required before publishing a PUBLIC discoverable *.vpqn service on hosted relays/directories.
// Private and allowlist peer meshes do not require a public attestation.
type PublisherAttestation struct {
	ServiceAddr           string            `json:"service_addr"`
	ServiceSignPub        ed25519.PublicKey `json:"service_sign_pub"`
	BondID                string            `json:"bond_id"`
	BondAmountMicrocredit uint64            `json:"bond_amount_microcredits"`
	Profile               ServiceProfile    `json:"profile"`
	IssuedAt              int64             `json:"issued_at"`
	ExpiresAt             int64             `json:"expires_at"`
	IssuerPub             ed25519.PublicKey `json:"issuer_pub"`
	IssuerSignature       []byte            `json:"issuer_signature"`
}

// IssuePublisherAttestation signs a bonded public publisher attestation.
func IssuePublisherAttestation(
	issuerPub ed25519.PublicKey,
	issuerPriv ed25519.PrivateKey,
	serviceAddr string,
	serviceSignPub ed25519.PublicKey,
	bondID string,
	bondAmount uint64,
	profile ServiceProfile,
	now time.Time,
	ttl time.Duration,
) (*PublisherAttestation, error) {
	if err := addr.ValidateSyntax(serviceAddr); err != nil {
		return nil, fmt.Errorf("safety: invalid service address: %w", err)
	}
	if len(serviceSignPub) != ed25519.PublicKeySize {
		return nil, errors.New("safety: invalid service signing key")
	}
	if strings.TrimSpace(bondID) == "" || bondAmount == 0 {
		return nil, errors.New("safety: public publisher requires non-empty bond_id and positive bond amount")
	}
	if err := ValidatePublicProfile(profile); err != nil {
		return nil, err
	}
	if ttl <= 0 {
		return nil, errors.New("safety: attestation ttl must be positive")
	}
	att := &PublisherAttestation{
		ServiceAddr:           strings.ToLower(strings.TrimSpace(serviceAddr)),
		ServiceSignPub:        append([]byte(nil), serviceSignPub...),
		BondID:                strings.TrimSpace(bondID),
		BondAmountMicrocredit: bondAmount,
		Profile:               profile,
		IssuedAt:              now.UTC().Unix(),
		ExpiresAt:             now.UTC().Add(ttl).Unix(),
		IssuerPub:             append([]byte(nil), issuerPub...),
	}
	att.IssuerSignature = ed25519.Sign(issuerPriv, att.canonicalPayload())
	return att, nil
}

func (a *PublisherAttestation) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-publisher-attestation-v1\x00")
	b.WriteString(a.ServiceAddr)
	b.WriteByte(0)
	b.Write(a.ServiceSignPub)
	b.WriteString(a.BondID)
	b.WriteByte(0)
	b.WriteString(string(a.Profile))
	b.WriteByte(0)
	var nums [24]byte
	binary.BigEndian.PutUint64(nums[0:8], a.BondAmountMicrocredit)
	binary.BigEndian.PutUint64(nums[8:16], uint64(a.IssuedAt))
	binary.BigEndian.PutUint64(nums[16:24], uint64(a.ExpiresAt))
	b.Write(nums[:])
	b.Write(a.IssuerPub)
	return b.Bytes()
}

// Verify checks trusted issuer membership, signature, bond floor, typed profile, and service binding.
func (a *PublisherAttestation) Verify(
	trustedIssuers map[string]ed25519.PublicKey,
	expectedAddr string,
	expectedSignPub ed25519.PublicKey,
	minBond uint64,
	now time.Time,
) error {
	if a == nil {
		return errors.New("safety: missing publisher attestation for public .vpqn service")
	}
	if err := ValidatePublicProfile(a.Profile); err != nil {
		return err
	}
	if !strings.EqualFold(a.ServiceAddr, strings.TrimSpace(expectedAddr)) {
		return errors.New("safety: publisher attestation service address mismatch")
	}
	if !bytes.Equal(a.ServiceSignPub, expectedSignPub) {
		return errors.New("safety: publisher attestation signing key mismatch")
	}
	if strings.TrimSpace(a.BondID) == "" || a.BondAmountMicrocredit < minBond {
		return fmt.Errorf("safety: publisher bond %d below minimum required %d", a.BondAmountMicrocredit, minBond)
	}
	ts := now.UTC().Unix()
	if a.ExpiresAt <= a.IssuedAt || ts < a.IssuedAt-300 || ts > a.ExpiresAt {
		return errors.New("safety: publisher attestation expired or not yet valid")
	}
	trustedPub, ok := trustedIssuers[KeyID(a.IssuerPub)]
	if !ok || !bytes.Equal(trustedPub, a.IssuerPub) {
		return errors.New("safety: untrusted publisher attestation issuer")
	}
	if len(a.IssuerSignature) != ed25519.SignatureSize {
		return errors.New("safety: invalid attestation signature length")
	}
	if !ed25519.Verify(trustedPub, a.canonicalPayload(), a.IssuerSignature) {
		return errors.New("safety: publisher attestation signature verification failed")
	}
	return nil
}
