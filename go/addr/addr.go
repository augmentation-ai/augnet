// Package addr implements self-certifying *.vpqn service addresses and
// cryptographically signed human-readable alias records.
//
// Every self-certifying address is deterministically derived from a node's
// Ed25519 signing public key and Hybrid X25519+ML-KEM-768 public key:
//
//	digest   = SHA-256("vpqn-addr-v1" || ed25519Pub || hybridKEMPub)   // 32 bytes
//	checksum = SHA-256(".vpqn checksum" || digest || versionByte)[:2]  // 2 bytes
//	raw      = digest || checksum || versionByte                       // 35 bytes
//	address  = lowercase_base32_nopad(raw) + ".vpqn"                   // 56 chars + ".vpqn"
package addr

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/pq"
)

const (
	Suffix         = ".vpqn"
	VersionV1 byte = 0x01
	rawAddrLen     = 32 + 2 + 1 // 35 bytes -> 56 base32 characters
	labelLen       = 56
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Identity holds a node or service's long-term Ed25519 signing key and
// Hybrid X25519+ML-KEM-768 post-quantum key.
type Identity struct {
	SignPub  ed25519.PublicKey
	SignPriv ed25519.PrivateKey
	KEM      *pq.HybridKEMKey
	address  string
}

// GenerateIdentity generates a new self-certifying QuantNet node identity.
func GenerateIdentity() (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("addr: ed25519 keygen: %w", err)
	}
	kem, err := pq.GenerateHybridKEMKey()
	if err != nil {
		return nil, fmt.Errorf("addr: hybrid kem keygen: %w", err)
	}
	a, err := DeriveAddress(pub, kem.PublicBytes())
	if err != nil {
		return nil, err
	}
	return &Identity{
		SignPub:  pub,
		SignPriv: priv,
		KEM:      kem,
		address:  a,
	}, nil
}

// Address returns the deterministic self-certifying <base32>.vpqn address.
func (id *Identity) Address() string { return id.address }

// KEMPubBytes returns the serialized Hybrid X25519+ML-KEM-768 public key.
func (id *Identity) KEMPubBytes() []byte { return id.KEM.PublicBytes() }

// SignPubHex returns the hex-encoded Ed25519 public key (used in allowlists).
func (id *Identity) SignPubHex() string { return hex.EncodeToString(id.SignPub) }

// Sign signs msg with the node's Ed25519 private key.
func (id *Identity) Sign(msg []byte) []byte { return ed25519.Sign(id.SignPriv, msg) }

// DeriveAddress deterministically derives <base32>.vpqn from Ed25519 and Hybrid KEM public keys.
func DeriveAddress(signPub ed25519.PublicKey, kemPub []byte) (string, error) {
	if len(signPub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("addr: invalid ed25519 public key length %d", len(signPub))
	}
	if len(kemPub) != pq.HybridPubSize {
		return "", fmt.Errorf("addr: invalid hybrid KEM public key length %d", len(kemPub))
	}
	h := sha256.New()
	h.Write([]byte("vpqn-addr-v1"))
	h.Write(signPub)
	h.Write(kemPub)
	digest := h.Sum(nil)

	cs := checksum(digest, VersionV1)
	raw := make([]byte, 0, rawAddrLen)
	raw = append(raw, digest...)
	raw = append(raw, cs[:]...)
	raw = append(raw, VersionV1)
	return strings.ToLower(b32.EncodeToString(raw)) + Suffix, nil
}

func checksum(digest []byte, ver byte) [2]byte {
	h := sha256.New()
	h.Write([]byte(".vpqn checksum"))
	h.Write(digest)
	h.Write([]byte{ver})
	sum := h.Sum(nil)
	return [2]byte{sum[0], sum[1]}
}

// ValidateSyntax checks that a is a well-formed self-certifying <base32>.vpqn address
// with a valid version byte and 2-byte SHA-256 checksum.
func ValidateSyntax(a string) error {
	norm := strings.ToLower(strings.TrimSpace(a))
	if !strings.HasSuffix(norm, Suffix) {
		return fmt.Errorf("addr: %q must end with %s", a, Suffix)
	}
	label := strings.TrimSuffix(norm, Suffix)
	if len(label) != labelLen {
		return fmt.Errorf("addr: label length %d, want %d", len(label), labelLen)
	}
	raw, err := b32.DecodeString(strings.ToUpper(label))
	if err != nil || len(raw) != rawAddrLen {
		return fmt.Errorf("addr: invalid base32 encoding in %q", a)
	}
	ver := raw[34]
	if ver != VersionV1 {
		return fmt.Errorf("addr: unsupported version 0x%02x", ver)
	}
	wantCS := checksum(raw[:32], ver)
	if !bytes.Equal(raw[32:34], wantCS[:]) {
		return fmt.Errorf("addr: checksum mismatch in %q", a)
	}
	return nil
}

// VerifyBinding verifies that address was deterministically derived from signPub and kemPub.
func VerifyBinding(address string, signPub ed25519.PublicKey, kemPub []byte) error {
	if err := ValidateSyntax(address); err != nil {
		return err
	}
	derived, err := DeriveAddress(signPub, kemPub)
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(address), derived) {
		return fmt.Errorf("addr: self-certifying binding mismatch for %q", address)
	}
	return nil
}

// SignedAliasRecord cryptographically binds a human-readable alias (e.g. "weather.vpqn")
// to a self-certifying <base32>.vpqn service address.
type SignedAliasRecord struct {
	Alias     string            `json:"alias"`
	Target    string            `json:"target"`
	Seq       uint64            `json:"seq"`
	IssuedAt  int64             `json:"issued_at"`
	ExpiresAt int64             `json:"expires_at"`
	SignPub   ed25519.PublicKey `json:"sign_pub"`
	KEMPub    []byte            `json:"kem_pub"`
	Signature []byte            `json:"signature"`
}

// SignAlias produces a signed human-readable alias record pointing to this identity's *.vpqn address.
func (id *Identity) SignAlias(alias string, seq uint64, now time.Time, ttl time.Duration) (*SignedAliasRecord, error) {
	norm, err := normalizeAlias(alias)
	if err != nil {
		return nil, err
	}
	if ttl <= 0 {
		return nil, errors.New("addr: alias ttl must be positive")
	}
	rec := &SignedAliasRecord{
		Alias:     norm,
		Target:    id.Address(),
		Seq:       seq,
		IssuedAt:  now.UTC().Unix(),
		ExpiresAt: now.UTC().Add(ttl).Unix(),
		SignPub:   append([]byte(nil), id.SignPub...),
		KEMPub:    append([]byte(nil), id.KEMPubBytes()...),
	}
	rec.Signature = ed25519.Sign(id.SignPriv, rec.canonicalPayload())
	return rec, nil
}

func (r *SignedAliasRecord) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-alias-v1\x00")
	b.WriteString(r.Alias)
	b.WriteByte(0)
	b.WriteString(r.Target)
	b.WriteByte(0)
	var nums [24]byte
	binary.BigEndian.PutUint64(nums[0:8], r.Seq)
	binary.BigEndian.PutUint64(nums[8:16], uint64(r.IssuedAt))
	binary.BigEndian.PutUint64(nums[16:24], uint64(r.ExpiresAt))
	b.Write(nums[:])
	b.Write(r.SignPub)
	b.Write(r.KEMPub)
	return b.Bytes()
}

// Verify checks alias syntax, self-certifying target binding, validity window, and Ed25519 signature.
func (r *SignedAliasRecord) Verify(now time.Time) error {
	if r == nil {
		return errors.New("addr: nil alias record")
	}
	norm, err := normalizeAlias(r.Alias)
	if err != nil {
		return err
	}
	if norm != r.Alias {
		return fmt.Errorf("addr: alias %q is not normalized", r.Alias)
	}
	if err := VerifyBinding(r.Target, r.SignPub, r.KEMPub); err != nil {
		return fmt.Errorf("addr: alias target binding invalid: %w", err)
	}
	ts := now.UTC().Unix()
	if r.ExpiresAt <= r.IssuedAt {
		return errors.New("addr: alias record has invalid validity window")
	}
	if ts < r.IssuedAt-300 {
		return errors.New("addr: alias record not yet valid")
	}
	if ts > r.ExpiresAt {
		return errors.New("addr: alias record expired")
	}
	if len(r.Signature) != ed25519.SignatureSize {
		return errors.New("addr: invalid alias signature length")
	}
	if !ed25519.Verify(r.SignPub, r.canonicalPayload(), r.Signature) {
		return errors.New("addr: alias signature verification failed")
	}
	return nil
}

func normalizeAlias(alias string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(alias))
	if !strings.HasSuffix(norm, Suffix) {
		return "", fmt.Errorf("addr: alias %q must end with %s", alias, Suffix)
	}
	stem := strings.TrimSuffix(norm, Suffix)
	if len(stem) < 1 || len(stem) > 128 {
		return "", fmt.Errorf("addr: alias %q has invalid length", alias)
	}
	for _, part := range strings.Split(stem, ".") {
		if len(part) == 0 || len(part) > 63 {
			return "", fmt.Errorf("addr: alias %q has invalid label", alias)
		}
		for i, ch := range part {
			ok := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || (ch == '-' && i > 0 && i < len(part)-1)
			if !ok {
				return "", fmt.Errorf("addr: alias %q contains invalid character %q", alias, ch)
			}
		}
	}
	return norm, nil
}

// AliasBook is a local/federated registry of verified SignedAliasRecords.
// It enforces signature verification and monotonic sequence numbers to prevent rollbacks.
type AliasBook struct {
	mu      sync.RWMutex
	records map[string]*SignedAliasRecord
}

func NewAliasBook() *AliasBook {
	return &AliasBook{records: make(map[string]*SignedAliasRecord)}
}

// Register verifies and stores a SignedAliasRecord.
func (ab *AliasBook) Register(rec *SignedAliasRecord, now time.Time) error {
	if err := rec.Verify(now); err != nil {
		return err
	}
	ab.mu.Lock()
	defer ab.mu.Unlock()
	if prev, ok := ab.records[rec.Alias]; ok {
		if !bytes.Equal(prev.SignPub, rec.SignPub) {
			return fmt.Errorf("addr: alias %q already bound to a different identity key", rec.Alias)
		}
		if rec.Seq <= prev.Seq {
			return fmt.Errorf("addr: alias %q seq %d must be greater than existing seq %d", rec.Alias, rec.Seq, prev.Seq)
		}
	}
	cp := *rec
	ab.records[rec.Alias] = &cp
	return nil
}

// Resolve returns the self-certifying *.vpqn address for either a raw *.vpqn address
// or a verified alias in the book.
func (ab *AliasBook) Resolve(name string, now time.Time) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	if ValidateSyntax(norm) == nil {
		return norm, nil
	}
	ab.mu.RLock()
	rec, ok := ab.records[norm]
	ab.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("addr: unknown alias %q", name)
	}
	if err := rec.Verify(now); err != nil {
		return "", err
	}
	return rec.Target, nil
}
