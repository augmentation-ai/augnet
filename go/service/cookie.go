package service

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/addr"
)

// BotCookie ("Cookies for bots") is a Cryptographic Capability Cookie:
//   - Origin-bound: strictly scoped to one *.vpqn OriginAddr (zero cross-site tracking).
//   - Key-bound: tied to HolderSignPub; presentation requires a fresh Ed25519 proof-of-possession
//     signature so stolen cookies cannot be replayed by another agent.
//   - Expiring & revocable: carries explicit TTL, scope, entitlements, and prepaid call budget.
type BotCookie struct {
	CookieID              string            `json:"cookie_id"`
	OriginAddr            string            `json:"origin_addr"`
	HolderSignPub         ed25519.PublicKey `json:"holder_sign_pub"`
	Scope                 string            `json:"scope"`
	Entitlements          []string          `json:"entitlements,omitempty"`
	PrepaidCallsRemaining uint64            `json:"prepaid_calls_remaining,omitempty"`
	IssuedAt              int64             `json:"issued_at"`
	ExpiresAt             int64             `json:"expires_at"`
	ServiceSignature      []byte            `json:"service_signature"`
}

// CookieProof proves that the presenting agent holds the private key matching BotCookie.HolderSignPub
// for this exact origin and request nonce.
type CookieProof struct {
	CookieID     string `json:"cookie_id"`
	OriginAddr   string `json:"origin_addr"`
	RequestNonce string `json:"request_nonce"`
	Timestamp    int64  `json:"timestamp"`
	HolderSig    []byte `json:"holder_sig"`
}

// IssueBotCookie mints an origin-bound, holder-key-bound capability cookie signed by svcID.
func IssueBotCookie(
	svcID *addr.Identity,
	holderSignPub ed25519.PublicKey,
	scope string,
	entitlements []string,
	prepaidCalls uint64,
	now time.Time,
	ttl time.Duration,
) (*BotCookie, error) {
	if svcID == nil || len(holderSignPub) != ed25519.PublicKeySize {
		return nil, errors.New("cookie: service identity and valid holder public key required")
	}
	if ttl <= 0 {
		return nil, errors.New("cookie: ttl must be positive")
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, err
	}
	c := &BotCookie{
		CookieID:              "bck_" + hex.EncodeToString(idBytes[:]),
		OriginAddr:            svcID.Address(),
		HolderSignPub:         append([]byte(nil), holderSignPub...),
		Scope:                 strings.TrimSpace(scope),
		Entitlements:          append([]string(nil), entitlements...),
		PrepaidCallsRemaining: prepaidCalls,
		IssuedAt:              now.UTC().Unix(),
		ExpiresAt:             now.UTC().Add(ttl).Unix(),
	}
	c.ServiceSignature = svcID.Sign(c.canonicalPayload())
	return c, nil
}

func writeLenBytes(b *bytes.Buffer, data []byte) {
	var ln [4]byte
	binary.BigEndian.PutUint32(ln[:], uint32(len(data)))
	b.Write(ln[:])
	b.Write(data)
}

func writeLenStr(b *bytes.Buffer, s string) {
	writeLenBytes(b, []byte(s))
}

func (c *BotCookie) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-bot-cookie-v2\x00")
	writeLenStr(&b, c.CookieID)
	writeLenStr(&b, c.OriginAddr)
	writeLenBytes(&b, c.HolderSignPub)
	writeLenStr(&b, c.Scope)
	var entCount [4]byte
	binary.BigEndian.PutUint32(entCount[:], uint32(len(c.Entitlements)))
	b.Write(entCount[:])
	for _, e := range c.Entitlements {
		writeLenStr(&b, e)
	}
	var nums [24]byte
	binary.BigEndian.PutUint64(nums[0:8], c.PrepaidCallsRemaining)
	binary.BigEndian.PutUint64(nums[8:16], uint64(c.IssuedAt))
	binary.BigEndian.PutUint64(nums[16:24], uint64(c.ExpiresAt))
	b.Write(nums[:])
	return b.Bytes()
}

// CreateProof signs a fresh proof-of-possession binding this cookie to requestNonce and OriginAddr.
func (c *BotCookie) CreateProof(holder *addr.Identity, requestNonce string, now time.Time) (*CookieProof, error) {
	if c == nil || holder == nil {
		return nil, errors.New("cookie: nil cookie or holder")
	}
	p := &CookieProof{
		CookieID:     c.CookieID,
		OriginAddr:   c.OriginAddr,
		RequestNonce: requestNonce,
		Timestamp:    now.UTC().Unix(),
	}
	p.HolderSig = holder.Sign(p.canonicalPayload())
	return p, nil
}

func (p *CookieProof) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-bot-cookie-pop-v2\x00")
	writeLenStr(&b, p.CookieID)
	writeLenStr(&b, p.OriginAddr)
	writeLenStr(&b, p.RequestNonce)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(p.Timestamp))
	b.Write(ts[:])
	return b.Bytes()
}

// VerifyBotCookieProof verifies origin binding, service signature, expiry, nonce match,
// and holder key proof-of-possession.
func VerifyBotCookieProof(
	svcID *addr.Identity,
	cookie *BotCookie,
	proof *CookieProof,
	expectedNonce string,
	now time.Time,
) error {
	if svcID == nil || cookie == nil || proof == nil {
		return errors.New("cookie: missing cookie or proof")
	}
	if !strings.EqualFold(cookie.OriginAddr, svcID.Address()) {
		return errors.New("cookie: origin mismatch (cross-site cookie refused)")
	}
	if len(cookie.ServiceSignature) != ed25519.SignatureSize ||
		!ed25519.Verify(svcID.SignPub, cookie.canonicalPayload(), cookie.ServiceSignature) {
		return errors.New("cookie: service signature invalid")
	}
	ts := now.UTC().Unix()
	if ts < cookie.IssuedAt-300 || ts > cookie.ExpiresAt {
		return errors.New("cookie: expired or not yet valid")
	}
	if proof.CookieID != cookie.CookieID || !strings.EqualFold(proof.OriginAddr, cookie.OriginAddr) {
		return errors.New("cookie: proof does not match cookie id or origin")
	}
	if expectedNonce != "" && proof.RequestNonce != expectedNonce {
		return errors.New("cookie: proof nonce mismatch")
	}
	if proof.Timestamp < ts-300 || proof.Timestamp > ts+300 {
		return errors.New("cookie: proof timestamp out of skew window")
	}
	if len(proof.HolderSig) != ed25519.SignatureSize ||
		!ed25519.Verify(cookie.HolderSignPub, proof.canonicalPayload(), proof.HolderSig) {
		return errors.New("cookie: holder proof-of-possession failed (replay/theft rejected)")
	}
	return nil
}

// EncryptedCookieJar stores BotCookies locally encrypted with AES-256-GCM, strictly partitioned
// by exact *.vpqn OriginAddr, with 1-click Wipe().
type EncryptedCookieJar struct {
	mu      sync.RWMutex
	aead    cipher.AEAD
	entries map[string][]*BotCookie // origin_addr -> cookies
}

// NewEncryptedCookieJar initializes an AES-256-GCM backed cookie jar.
func NewEncryptedCookieJar(masterKey32 []byte) (*EncryptedCookieJar, error) {
	if len(masterKey32) != 32 {
		return nil, fmt.Errorf("cookie jar: master key must be 32 bytes (got %d)", len(masterKey32))
	}
	blk, err := aes.NewCipher(masterKey32)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return &EncryptedCookieJar{
		aead:    gcm,
		entries: make(map[string][]*BotCookie),
	}, nil
}

// Store saves an origin-bound BotCookie into the jar.
func (j *EncryptedCookieJar) Store(c *BotCookie) error {
	if c == nil || c.OriginAddr == "" || c.CookieID == "" {
		return errors.New("cookie jar: invalid cookie")
	}
	origin := strings.ToLower(strings.TrimSpace(c.OriginAddr))
	j.mu.Lock()
	defer j.mu.Unlock()
	cp := *c
	list := j.entries[origin]
	for i, existing := range list {
		if existing.CookieID == c.CookieID {
			list[i] = &cp
			j.entries[origin] = list
			return nil
		}
	}
	j.entries[origin] = append(list, &cp)
	return nil
}

// GetForOrigin returns only non-expired cookies strictly bound to originAddr.
func (j *EncryptedCookieJar) GetForOrigin(originAddr string, now time.Time) []*BotCookie {
	origin := strings.ToLower(strings.TrimSpace(originAddr))
	ts := now.UTC().Unix()
	j.mu.RLock()
	defer j.mu.RUnlock()
	var out []*BotCookie
	for _, c := range j.entries[origin] {
		if ts <= c.ExpiresAt {
			cp := *c
			out = append(out, &cp)
		}
	}
	return out
}

// ExportEncryptedBlob serializes and encrypts the entire jar with AES-256-GCM (nonce || ciphertext).
func (j *EncryptedCookieJar) ExportEncryptedBlob() ([]byte, error) {
	j.mu.RLock()
	plain, err := json.Marshal(j.entries)
	j.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, j.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	sealed := j.aead.Seal(nonce, nonce, plain, []byte("vpqn-cookie-jar-v1"))
	return sealed, nil
}

// ImportEncryptedBlob decrypts and replaces jar entries from an ExportEncryptedBlob output.
func (j *EncryptedCookieJar) ImportEncryptedBlob(blob []byte) error {
	ns := j.aead.NonceSize()
	if len(blob) < ns {
		return errors.New("cookie jar: encrypted blob too short")
	}
	plain, err := j.aead.Open(nil, blob[:ns], blob[ns:], []byte("vpqn-cookie-jar-v1"))
	if err != nil {
		return fmt.Errorf("cookie jar: decrypt failed: %w", err)
	}
	var m map[string][]*BotCookie
	if err := json.Unmarshal(plain, &m); err != nil {
		return err
	}
	j.mu.Lock()
	j.entries = m
	j.mu.Unlock()
	return nil
}

// Wipe performs an immediate 1-click wipe of all stored cookies in memory.
func (j *EncryptedCookieJar) Wipe() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.entries = make(map[string][]*BotCookie)
}
