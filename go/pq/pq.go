// Package pq implements AugNet's post-quantum transport (TLS 1.3 with X25519MLKEM768
// and mandatory Ed25519 certificate pinning)
// and adds Hybrid X25519 + ML-KEM-768 (FIPS 203) key encapsulation for layered
// multi-hop post-quantum onion circuits and end-to-end service handshakes.
package pq

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"
)

// PQMode controls whether classical-only TLS handshakes are refused.
type PQMode int

const (
	PQRequire PQMode = iota // refuse any handshake that is not hybrid PQ
	PQPrefer                // offer PQ first, accept classical fallback, report it
)

const (
	X25519KeySize        = 32
	HybridPubSize        = X25519KeySize + mlkem.EncapsulationKeySize768 // 32 + 1184 = 1216 bytes
	HybridCiphertextSize = X25519KeySize + mlkem.CiphertextSize768       // 32 + 1088 = 1120 bytes
	HybridSecretSize     = 32
)

var (
	pqCurves     = []tls.CurveID{tls.X25519MLKEM768}
	preferCurves = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	errNotPQ     = errors.New("vpqn: handshake did not negotiate post-quantum hybrid key exchange")
)

// NewNodeCert creates a fresh Ed25519 TLS certificate for a relay or node listener.
func NewNodeCert(name string) (tls.Certificate, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	return NewNodeCertFromKey(name, priv)
}

// NewNodeCertFromKey builds a self-signed Ed25519 TLS certificate from an existing Ed25519 private key.
func NewNodeCertFromKey(name string, priv ed25519.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		DNSNames:     []string{name},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// Fingerprint returns the SHA-256 hex digest of a DER certificate for pinning.
func Fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

func curves(m PQMode) []tls.CurveID {
	if m == PQRequire {
		return pqCurves
	}
	return preferCurves
}

// ServerConfig returns the TLS 1.3 config for a VPQN/QuantNet listener.
func ServerConfig(cert tls.Certificate, m PQMode) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{cert},
		CurvePreferences: curves(m),
		VerifyConnection: func(cs tls.ConnectionState) error {
			if m == PQRequire && !IsPQ(cs) {
				return errNotPQ
			}
			return nil
		},
	}
}

func isValidCertPin(pin string) bool {
	if len(pin) != 64 {
		return false
	}
	_, err := hex.DecodeString(pin)
	return err == nil
}

// ClientConfig returns the TLS 1.3 client config enforcing PQMode and mandatory 64-hex SHA-256 certificate pinning.
// Empty or malformed pins fail closed inside VerifyConnection (zero unauthenticated mode).
func ClientConfig(m PQMode, pin string) *tls.Config {
	normalizedPin := strings.ToLower(strings.TrimSpace(pin))
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   curves(m),
		InsecureSkipVerify: true, // relay/peer identity is strictly authenticated via mandatory SHA-256 cert pin
		VerifyConnection: func(cs tls.ConnectionState) error {
			if !isValidCertPin(normalizedPin) {
				return errors.New("vpqn: valid 64-hex SHA-256 server certificate pin is required")
			}
			if len(cs.PeerCertificates) == 0 || cs.PeerCertificates[0] == nil {
				return errors.New("vpqn: no server certificate")
			}
			if m == PQRequire && !IsPQ(cs) {
				return errNotPQ
			}
			leaf := cs.PeerCertificates[0]
			now := time.Now()
			if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
				return errors.New("vpqn: server certificate expired or not yet valid")
			}
			if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.IsCA || len(leaf.UnhandledCriticalExtensions) > 0 {
				return errors.New("vpqn: server certificate failed key usage or purpose checks")
			}
			expected, err := hex.DecodeString(normalizedPin)
			if err != nil || len(expected) != sha256.Size {
				return errors.New("vpqn: valid 64-hex SHA-256 server certificate pin is required")
			}
			actual := sha256.Sum256(leaf.Raw)
			if subtle.ConstantTimeCompare(actual[:], expected) != 1 {
				return errors.New("vpqn: server certificate does not match the pin")
			}
			return leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature)
		},
	}
}

// IsPQ reports whether a finished TLS handshake negotiated a hybrid post-quantum key exchange.
func IsPQ(cs tls.ConnectionState) bool {
	return cs.CurveID == tls.X25519MLKEM768
}

// Describe returns a one-line human-readable summary of a TLS handshake.
func Describe(cs tls.ConnectionState) string {
	kind := "CLASSICAL FALLBACK"
	if IsPQ(cs) {
		kind = "post-quantum hybrid"
	}
	return fmt.Sprintf("TLS %s, key exchange %s (%s), cipher %s", tlsVersion(cs.Version), cs.CurveID, kind, tls.CipherSuiteName(cs.CipherSuite))
}

func tlsVersion(v uint16) string {
	if v == tls.VersionTLS13 {
		return "1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// HybridKEMKey is a combined X25519 + ML-KEM-768 key pair used for per-hop onion
// circuit key exchange and end-to-end service handshakes.
type HybridKEMKey struct {
	xPriv  *ecdh.PrivateKey
	mlPriv *mlkem.DecapsulationKey768
}

// GenerateHybridKEMKey creates a fresh X25519 + ML-KEM-768 key pair.
func GenerateHybridKEMKey() (*HybridKEMKey, error) {
	xp, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("vpqn: x25519 keygen: %w", err)
	}
	mp, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("vpqn: ml-kem-768 keygen: %w", err)
	}
	return &HybridKEMKey{xPriv: xp, mlPriv: mp}, nil
}

// PublicBytes encodes the hybrid public key as x25519Pub(32) || mlkem768EncapKey(1184).
func (k *HybridKEMKey) PublicBytes() []byte {
	out := make([]byte, 0, HybridPubSize)
	out = append(out, k.xPriv.PublicKey().Bytes()...)
	out = append(out, k.mlPriv.EncapsulationKey().Bytes()...)
	return out
}

// HybridEncapsulate encapsulates a 32-byte hybrid shared secret to peerPub (X25519 || ML-KEM-768),
// domain-separated by contextInfo.
func HybridEncapsulate(peerPub []byte, contextInfo []byte) (ciphertext []byte, sharedSecret []byte, err error) {
	if len(peerPub) != HybridPubSize {
		return nil, nil, fmt.Errorf("vpqn: invalid hybrid public key length %d (want %d)", len(peerPub), HybridPubSize)
	}
	peerX, err := ecdh.X25519().NewPublicKey(peerPub[:X25519KeySize])
	if err != nil {
		return nil, nil, fmt.Errorf("vpqn: invalid peer x25519 key: %w", err)
	}
	peerML, err := mlkem.NewEncapsulationKey768(peerPub[X25519KeySize:])
	if err != nil {
		return nil, nil, fmt.Errorf("vpqn: invalid peer ml-kem-768 key: %w", err)
	}

	ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("vpqn: ephemeral x25519 keygen: %w", err)
	}
	xSS, err := ephX.ECDH(peerX)
	if err != nil {
		return nil, nil, fmt.Errorf("vpqn: x25519 ecdh: %w", err)
	}
	mlSS, mlCT := peerML.Encapsulate()

	ct := make([]byte, 0, HybridCiphertextSize)
	ct = append(ct, ephX.PublicKey().Bytes()...)
	ct = append(ct, mlCT...)

	ss, err := combineHybridSecret(xSS, mlSS, ct, peerPub, contextInfo)
	if err != nil {
		return nil, nil, err
	}
	return ct, ss, nil
}

// Decapsulate recovers the 32-byte hybrid shared secret from ciphertext (ephemeralX25519 || mlkem768CT).
func (k *HybridKEMKey) Decapsulate(ciphertext []byte, contextInfo []byte) ([]byte, error) {
	if len(ciphertext) != HybridCiphertextSize {
		return nil, fmt.Errorf("vpqn: invalid hybrid ciphertext length %d (want %d)", len(ciphertext), HybridCiphertextSize)
	}
	ephX, err := ecdh.X25519().NewPublicKey(ciphertext[:X25519KeySize])
	if err != nil {
		return nil, fmt.Errorf("vpqn: invalid ephemeral x25519 key: %w", err)
	}
	xSS, err := k.xPriv.ECDH(ephX)
	if err != nil {
		return nil, fmt.Errorf("vpqn: x25519 ecdh: %w", err)
	}
	mlSS, err := k.mlPriv.Decapsulate(ciphertext[X25519KeySize:])
	if err != nil {
		return nil, fmt.Errorf("vpqn: ml-kem-768 decapsulate: %w", err)
	}
	return combineHybridSecret(xSS, mlSS, ciphertext, k.PublicBytes(), contextInfo)
}

func combineHybridSecret(xSS, mlSS, ct, peerPub, contextInfo []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(xSS)+len(mlSS))
	ikm = append(ikm, xSS...)
	ikm = append(ikm, mlSS...)

	saltHash := sha256.New()
	saltHash.Write([]byte("vpqn-hybrid-x25519-mlkem768-v1"))
	saltHash.Write(ct)
	saltHash.Write(peerPub)
	salt := saltHash.Sum(nil)

	info := "quantnet-hybrid-kem:" + string(contextInfo)
	return hkdf.Key(sha256.New, ikm, salt, info, HybridSecretSize)
}
