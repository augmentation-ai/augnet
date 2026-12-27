package service

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

// AccessMode controls who may connect to an exposed *.vpqn service.
type AccessMode string

const (
	AccessPrivate   AccessMode = "private"   // owner pubkey only
	AccessAllowlist AccessMode = "allowlist" // explicit list of allowed Ed25519 pubkeys
	AccessPublic    AccessMode = "public"    // any client (subject to hosted attestation/CRL policies)
)

// AccessPolicy enforces private, allowlist, or public authorization using cryptographic
// Ed25519 challenge-response over the E2E post-quantum session.
type AccessPolicy struct {
	Mode      AccessMode
	OwnerPub  ed25519.PublicKey
	Allowlist map[string]ed25519.PublicKey
}

func NewAccessPolicy(mode AccessMode, ownerPub ed25519.PublicKey, allowlist []ed25519.PublicKey) (*AccessPolicy, error) {
	switch mode {
	case AccessPrivate, AccessAllowlist, AccessPublic:
	default:
		return nil, fmt.Errorf("policy: invalid access mode %q", mode)
	}
	p := &AccessPolicy{
		Mode:      mode,
		OwnerPub:  append([]byte(nil), ownerPub...),
		Allowlist: make(map[string]ed25519.PublicKey, len(allowlist)),
	}
	for _, k := range allowlist {
		if len(k) == ed25519.PublicKeySize {
			p.Allowlist[hex.EncodeToString(k)] = append([]byte(nil), k...)
		}
	}
	if mode == AccessPrivate && len(p.OwnerPub) != ed25519.PublicKeySize {
		return nil, errors.New("policy: private mode requires owner Ed25519 public key")
	}
	return p, nil
}

func (p *AccessPolicy) RequiresClientAuth() bool {
	return p.Mode == AccessPrivate || p.Mode == AccessAllowlist
}

func (p *AccessPolicy) Authorize(clientPub ed25519.PublicKey, challenge, sig []byte) error {
	if p.Mode == AccessPublic {
		return nil
	}
	if len(clientPub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return errors.New("policy: missing client authentication proof")
	}
	allowed := false
	switch p.Mode {
	case AccessPrivate:
		allowed = bytes.Equal(clientPub, p.OwnerPub)
	case AccessAllowlist:
		if len(p.OwnerPub) == ed25519.PublicKeySize && bytes.Equal(clientPub, p.OwnerPub) {
			allowed = true
		} else if _, ok := p.Allowlist[hex.EncodeToString(clientPub)]; ok {
			allowed = true
		}
	}
	if !allowed {
		return errors.New("policy: client public key not authorized")
	}
	if !ed25519.Verify(clientPub, challenge, sig) {
		return errors.New("policy: client challenge signature invalid")
	}
	return nil
}

type authChallenge struct {
	Challenge []byte `json:"challenge"`
	Required  bool   `json:"required"`
}

type authResponse struct {
	ClientPub ed25519.PublicKey `json:"client_pub,omitempty"`
	Signature []byte            `json:"signature,omitempty"`
}

func newAuthChallenge(required bool) (authChallenge, error) {
	ch := make([]byte, 32)
	if _, err := rand.Read(ch); err != nil {
		return authChallenge{}, err
	}
	return authChallenge{Challenge: ch, Required: required}, nil
}
