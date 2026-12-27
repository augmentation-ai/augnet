package safety

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/addr"
)

// AbuseReason identifies why a *.vpqn key was revoked.
type AbuseReason string

const (
	ReasonCSAMZeroTolerance AbuseReason = "CSAM_ZERO_TOLERANCE"
	ReasonIllegalAbuse      AbuseReason = "ILLEGAL_ABUSE"
	ReasonPolicyViolation   AbuseReason = "POLICY_VIOLATION"
)

// ValidateAbuseReason enforces the closed enum of permitted abuse revocation reasons.
func ValidateAbuseReason(reason AbuseReason) error {
	switch reason {
	case ReasonCSAMZeroTolerance, ReasonIllegalAbuse, ReasonPolicyViolation:
		return nil
	default:
		return fmt.Errorf("safety: unsupported revocation reason %q", reason)
	}
}

func writeLenPrefixedString(b *bytes.Buffer, s string) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(s)))
	b.Write(hdr[:])
	b.WriteString(s)
}

// AbuseRevocationCert is a signed CRL-style certificate that immediately cuts off
// an abusive *.vpqn key across all compliant relays, directories, and clients, and
// authorizes slashing the publisher's revocable bond.
type AbuseRevocationCert struct {
	TargetAddr    string            `json:"target_addr"`
	TargetSignPub ed25519.PublicKey `json:"target_sign_pub"`
	BondID        string            `json:"bond_id,omitempty"`
	Reason        AbuseReason       `json:"reason"`
	Seq           uint64            `json:"seq"`
	RevokedAt     int64             `json:"revoked_at"`
	IssuerPub     ed25519.PublicKey `json:"issuer_pub"`
	Signature     []byte            `json:"signature"`
}

// IssueRevocationCert signs an AbuseRevocationCert with an authorized issuer key.
func IssueRevocationCert(
	issuerPub ed25519.PublicKey,
	issuerPriv ed25519.PrivateKey,
	targetAddr string,
	targetSignPub ed25519.PublicKey,
	bondID string,
	reason AbuseReason,
	seq uint64,
	now time.Time,
) (*AbuseRevocationCert, error) {
	if err := addr.ValidateSyntax(targetAddr); err != nil {
		return nil, fmt.Errorf("safety: invalid revocation target address: %w", err)
	}
	if len(targetSignPub) != ed25519.PublicKeySize {
		return nil, errors.New("safety: invalid target signing key")
	}
	if err := ValidateAbuseReason(reason); err != nil {
		return nil, err
	}
	c := &AbuseRevocationCert{
		TargetAddr:    strings.ToLower(strings.TrimSpace(targetAddr)),
		TargetSignPub: append([]byte(nil), targetSignPub...),
		BondID:        strings.TrimSpace(bondID),
		Reason:        reason,
		Seq:           seq,
		RevokedAt:     now.UTC().Unix(),
		IssuerPub:     append([]byte(nil), issuerPub...),
	}
	c.Signature = ed25519.Sign(issuerPriv, c.canonicalPayload())
	return c, nil
}

func (c *AbuseRevocationCert) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-abuse-revocation-v2\x00")
	writeLenPrefixedString(&b, c.TargetAddr)
	b.Write(c.TargetSignPub)
	writeLenPrefixedString(&b, c.BondID)
	writeLenPrefixedString(&b, string(c.Reason))
	var nums [16]byte
	binary.BigEndian.PutUint64(nums[0:8], c.Seq)
	binary.BigEndian.PutUint64(nums[8:16], uint64(c.RevokedAt))
	b.Write(nums[:])
	b.Write(c.IssuerPub)
	return b.Bytes()
}

// RevocationList is a fail-closed, thread-safe signed CRL enforced by relays, directories, and clients.
type RevocationList struct {
	mu             sync.RWMutex
	trustedIssuers map[string]ed25519.PublicKey
	byAddr         map[string]*AbuseRevocationCert
	byPubHex       map[string]*AbuseRevocationCert
	onRevoke       []func(*AbuseRevocationCert)
}

// NewRevocationList constructs a RevocationList trusting the given issuer public keys.
func NewRevocationList(issuers []ed25519.PublicKey) *RevocationList {
	m := make(map[string]ed25519.PublicKey, len(issuers))
	for _, pub := range issuers {
		if len(pub) == ed25519.PublicKeySize {
			m[KeyID(pub)] = append([]byte(nil), pub...)
		}
	}
	return &RevocationList{
		trustedIssuers: m,
		byAddr:         make(map[string]*AbuseRevocationCert),
		byPubHex:       make(map[string]*AbuseRevocationCert),
	}
}

// OnRevoke registers a callback invoked immediately whenever a valid revocation cert is applied
// (used by relays to terminate active circuits for that *.vpqn key within milliseconds).
func (rl *RevocationList) OnRevoke(fn func(*AbuseRevocationCert)) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.onRevoke = append(rl.onRevoke, fn)
}

// Apply verifies cert against trusted issuers and records the revocation permanently.
func (rl *RevocationList) Apply(cert *AbuseRevocationCert) error {
	if cert == nil {
		return errors.New("safety: nil revocation cert")
	}
	if err := addr.ValidateSyntax(cert.TargetAddr); err != nil {
		return err
	}
	if err := ValidateAbuseReason(cert.Reason); err != nil {
		return err
	}
	if len(cert.TargetSignPub) != ed25519.PublicKeySize {
		return errors.New("safety: invalid target pubkey in revocation cert")
	}
	if len(cert.Signature) != ed25519.SignatureSize {
		return errors.New("safety: invalid revocation signature length")
	}

	rl.mu.Lock()
	trustedPub, ok := rl.trustedIssuers[KeyID(cert.IssuerPub)]
	if !ok || !bytes.Equal(trustedPub, cert.IssuerPub) {
		rl.mu.Unlock()
		return errors.New("safety: revocation cert issuer is not trusted")
	}
	if !ed25519.Verify(trustedPub, cert.canonicalPayload(), cert.Signature) {
		rl.mu.Unlock()
		return errors.New("safety: revocation cert signature invalid")
	}
	cp := *cert
	normAddr := strings.ToLower(strings.TrimSpace(cert.TargetAddr))
	pubHex := hex.EncodeToString(cert.TargetSignPub)
	rl.byAddr[normAddr] = &cp
	rl.byPubHex[pubHex] = &cp
	callbacks := append([]func(*AbuseRevocationCert){}, rl.onRevoke...)
	rl.mu.Unlock()

	for _, fn := range callbacks {
		fn(&cp)
	}
	return nil
}

// IsRevoked reports whether either the *.vpqn address or Ed25519 public key is revoked.
func (rl *RevocationList) IsRevoked(address string, signPub ed25519.PublicKey) bool {
	if rl == nil {
		return false
	}
	rl.mu.RLock()
	defer rl.mu.RUnlock()
	if address != "" {
		if _, ok := rl.byAddr[strings.ToLower(strings.TrimSpace(address))]; ok {
			return true
		}
	}
	if len(signPub) == ed25519.PublicKeySize {
		if _, ok := rl.byPubHex[hex.EncodeToString(signPub)]; ok {
			return true
		}
	}
	return false
}
