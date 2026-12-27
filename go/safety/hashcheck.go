package safety

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/pq"
)

// MediaBoundaryMeta describes a hosted public ingress or storage boundary event.
// Safety hash checks run ONLY at hosted public ingress/storage boundaries -- never
// peeking into normal private/allowlist end-to-end encrypted payloads.
type MediaBoundaryMeta struct {
	Boundary    string `json:"boundary"`
	ServiceAddr string `json:"service_addr"`
	ContentType string `json:"content_type"`
	ByteLength  int    `json:"byte_length"`
	BondID      string `json:"bond_id,omitempty"`
}

// MediaSafetyVerdict is the deterministic outcome of a pluggable safety-hash check.
type MediaSafetyVerdict struct {
	Blocked   bool   `json:"blocked"`
	MatchHash string `json:"match_hash,omitempty"`
	Provider  string `json:"provider"`
	ReportRef string `json:"report_ref,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

// ComplianceReport is a structured lawful incident record routed STRICTLY through a
// private encrypted Law-Enforcement Reporting Queue (Canadian Mandatory Reporting Act /
// Cybertip.ca / NCMEC / RCMP). It NEVER contains raw illegal content and is NEVER
// published publicly (zero vigilante doxxing, zero illegal content redistribution).
type ComplianceReport struct {
	ReportRef           string            `json:"report_ref"`
	TargetReportChannel string            `json:"target_report_channel"`
	Provider            string            `json:"provider"`
	MatchHash           string            `json:"match_hash"`
	Meta                MediaBoundaryMeta `json:"meta"`
	DetectedAtUnix      int64             `json:"detected_at_unix"`
}

// SealedLEReport is a post-quantum (Hybrid X25519+ML-KEM-768 + AES-256-GCM) encrypted
// envelope queued strictly to the private Law-Enforcement Reporting Queue.
type SealedLEReport struct {
	ReportRef     string `json:"report_ref"`
	Channel       string `json:"channel"`
	KEMCiphertext []byte `json:"kem_ciphertext"`
	Nonce         []byte `json:"nonce"`
	Ciphertext    []byte `json:"ciphertext"`
}

// LawEnforcementReportQueue receives sealed encrypted compliance reports (Cybertip.ca / NCMEC / RCMP).
type LawEnforcementReportQueue interface {
	EnqueueSealed(ctx context.Context, env SealedLEReport) error
}

// SealComplianceReport encrypts a ComplianceReport to the reporting queue's Hybrid X25519+ML-KEM-768
// public key so no plaintext audit/publisher metadata is ever exposed outside authorized lawful reporting.
func SealComplianceReport(queueKEMPub []byte, r ComplianceReport) (SealedLEReport, error) {
	plain, err := json.Marshal(r)
	if err != nil {
		return SealedLEReport{}, err
	}
	ct, secret, err := pq.HybridEncapsulate(queueKEMPub, []byte("vpqn-le-compliance-queue-v1"))
	if err != nil {
		return SealedLEReport{}, err
	}
	blk, err := aes.NewCipher(secret)
	if err != nil {
		return SealedLEReport{}, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return SealedLEReport{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return SealedLEReport{}, err
	}
	sealed := gcm.Seal(nil, nonce, plain, []byte(r.ReportRef))
	return SealedLEReport{
		ReportRef:     r.ReportRef,
		Channel:       r.TargetReportChannel,
		KEMCiphertext: ct,
		Nonce:         nonce,
		Ciphertext:    sealed,
	}, nil
}

// OpenSealedComplianceReport decrypts a SealedLEReport using the authorized reporting queue key.
func OpenSealedComplianceReport(queueKEM *pq.HybridKEMKey, env SealedLEReport) (ComplianceReport, error) {
	if queueKEM == nil {
		return ComplianceReport{}, errors.New("safety: nil reporting queue key")
	}
	secret, err := queueKEM.Decapsulate(env.KEMCiphertext, []byte("vpqn-le-compliance-queue-v1"))
	if err != nil {
		return ComplianceReport{}, err
	}
	blk, err := aes.NewCipher(secret)
	if err != nil {
		return ComplianceReport{}, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return ComplianceReport{}, err
	}
	plain, err := gcm.Open(nil, env.Nonce, env.Ciphertext, []byte(env.ReportRef))
	if err != nil {
		return ComplianceReport{}, err
	}
	var out ComplianceReport
	if err := json.Unmarshal(plain, &out); err != nil {
		return ComplianceReport{}, err
	}
	return out, nil
}

// MediaSafetyChecker is the pluggable deterministic interface for PhotoDNA, Thorn Safer,
// or cryptographic hash-list checks at hosted public ingress/storage boundaries.
type MediaSafetyChecker interface {
	Name() string
	CheckMediaHash(ctx context.Context, meta MediaBoundaryMeta, contentHash []byte, sample []byte) (MediaSafetyVerdict, error)
}

// DeterministicHashChecker is a built-in fail-closed SHA-256 hash-list implementation
// of MediaSafetyChecker that emits structured NCMEC / Cybertip.ca compliance hooks.
type DeterministicHashChecker struct {
	name        string
	mu          sync.RWMutex
	blocked     map[string]struct{}
	onReport    func(ComplianceReport)
	queueKEMPub []byte
	leQueue     LawEnforcementReportQueue
}

// NewDeterministicHashChecker creates a hash-check gate preloaded with flagged digests.
func NewDeterministicHashChecker(name string, blockedHashes [][]byte, onReport func(ComplianceReport)) *DeterministicHashChecker {
	m := make(map[string]struct{}, len(blockedHashes))
	for _, h := range blockedHashes {
		m[hex.EncodeToString(h)] = struct{}{}
	}
	return &DeterministicHashChecker{
		name:     name,
		blocked:  m,
		onReport: onReport,
	}
}

// AttachSealedQueue configures an encrypted Law-Enforcement Reporting Queue (Cybertip.ca / NCMEC / RCMP).
func (c *DeterministicHashChecker) AttachSealedQueue(queueKEMPub []byte, q LawEnforcementReportQueue) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queueKEMPub = append([]byte(nil), queueKEMPub...)
	c.leQueue = q
}

func (c *DeterministicHashChecker) Name() string { return c.name }

func (c *DeterministicHashChecker) CheckMediaHash(ctx context.Context, meta MediaBoundaryMeta, contentHash []byte, sample []byte) (MediaSafetyVerdict, error) {
	if err := ctx.Err(); err != nil {
		return MediaSafetyVerdict{Blocked: true, Provider: c.name, Reason: "context cancelled (fail-closed)"}, err
	}
	digest := contentHash
	if len(digest) == 0 {
		sum := sha256.Sum256(sample)
		digest = sum[:]
	}
	hHex := hex.EncodeToString(digest)
	c.mu.RLock()
	_, hit := c.blocked[hHex]
	cb := c.onReport
	qPub := c.queueKEMPub
	leQ := c.leQueue
	c.mu.RUnlock()

	if hit {
		ref := fmt.Sprintf("rep-%s-%d", hHex[:12], time.Now().UTC().UnixNano())
		rep := ComplianceReport{
			ReportRef:           ref,
			TargetReportChannel: "NCMEC/Cybertip.ca",
			Provider:            c.name,
			MatchHash:           hHex,
			Meta:                meta,
			DetectedAtUnix:      time.Now().UTC().Unix(),
		}
		if leQ != nil && len(qPub) > 0 {
			sealed, err := SealComplianceReport(qPub, rep)
			if err != nil {
				return MediaSafetyVerdict{Blocked: true, MatchHash: hHex, Provider: c.name, ReportRef: ref, Reason: "seal compliance report failed"}, err
			}
			if err := leQ.EnqueueSealed(ctx, sealed); err != nil {
				return MediaSafetyVerdict{Blocked: true, MatchHash: hHex, Provider: c.name, ReportRef: ref, Reason: "enqueue compliance report failed"}, err
			}
		}
		if cb != nil {
			cb(rep)
		}
		return MediaSafetyVerdict{
			Blocked:   true,
			MatchHash: hHex,
			Provider:  c.name,
			ReportRef: ref,
			Reason:    "matched zero-tolerance media safety hash database",
		}, nil
	}
	return MediaSafetyVerdict{Blocked: false, Provider: c.name}, nil
}
