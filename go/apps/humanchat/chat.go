// Package humanchat implements QuantNet's post-quantum end-to-end encrypted human
// messenger (human_chat) over 3-hop *.vpqn circuits with:
//   - Direct 1:1 E2EE sessions with symmetric HKDF ratcheting + Hybrid X25519+ML-KEM-768
//     PQ ratchet steps (Forward Secrecy + Post-Compromise Security)
//   - Group E2EE chats with Hybrid PQ per-member key distribution and instant epoch re-keying
//     on member removal (removed members cannot decrypt subsequent epochs)
//   - VPQN Drop attachment pointers (encrypted pointer metadata instead of inline binary blobs)
package humanchat

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/pq"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/service"
)

// VPQNDropPointer references an encrypted file stored/served via VPQN Drop without
// stuffing raw binary blobs inside chat control frames.
type VPQNDropPointer struct {
	DropID         string `json:"drop_id"`
	OriginVPQN     string `json:"origin_vpqn"`
	ContentSHA256  []byte `json:"content_sha256"`
	FileKeyWrapped []byte `json:"file_key_wrapped"`
	SizeBytes      uint64 `json:"size_bytes"`
	MimeType       string `json:"mime_type"`
	ExpiresAtUnix  int64  `json:"expires_at_unix"`
}

// ChatPlaintext is the decrypted message body + optional VPQN Drop pointer.
type ChatPlaintext struct {
	Text      string           `json:"text"`
	Drop      *VPQNDropPointer `json:"drop,omitempty"`
	SentAt    int64            `json:"sent_at"`
	Sender    string           `json:"sender"`
}

// SessionInit carries the initial Hybrid X25519+ML-KEM-768 ciphertext establishing a 1:1 session.
type SessionInit struct {
	SessionID     string            `json:"session_id"`
	SenderAddr    string            `json:"sender_addr"`
	SenderSignPub ed25519.PublicKey `json:"sender_sign_pub"`
	SenderKEMPub  []byte            `json:"sender_kem_pub"`
	RecipientAddr string            `json:"recipient_addr"`
	KEMCiphertext []byte            `json:"kem_ct"`
	Signature     []byte            `json:"signature"`
}

// PQRatchetStep mixes a fresh Hybrid X25519+ML-KEM-768 encapsulation into the root & chain keys
// for post-compromise security.
type PQRatchetStep struct {
	SessionID     string `json:"session_id"`
	RatchetEpoch  uint64 `json:"ratchet_epoch"`
	KEMCiphertext []byte `json:"kem_ct"`
	Signature     []byte `json:"signature"`
}

// EncryptedDirectMessage is one forward-secret ratcheted ciphertext frame.
type EncryptedDirectMessage struct {
	SessionID    string `json:"session_id"`
	RatchetEpoch uint64 `json:"ratchet_epoch"`
	MsgIndex     uint64 `json:"msg_index"`
	Nonce        []byte `json:"nonce"`
	Ciphertext   []byte `json:"ciphertext"`
}

// DirectSession holds ratcheting cryptographic state for a 1:1 PQ E2EE chat.
type DirectSession struct {
	mu           sync.Mutex
	sessionID    string
	selfID       *addr.Identity
	peerAddr     string
	peerSignPub  ed25519.PublicKey
	rootKey      []byte
	chainKey     []byte
	ratchetEpoch uint64
	sendIndex    uint64
	recvIndex    uint64
}

func kdfDerive(ikm, salt []byte, info string) ([]byte, error) {
	return hkdf.Key(sha256.New, ikm, salt, info, 32)
}

func kdfChainStep(chainKey []byte) (nextChainKey, msgKey []byte, err error) {
	nextChainKey, err = kdfDerive(chainKey, []byte("vpqn-chat-chain-v1"), "next-chain")
	if err != nil {
		return nil, nil, err
	}
	msgKey, err = kdfDerive(chainKey, []byte("vpqn-chat-chain-v1"), "msg-key")
	return nextChainKey, msgKey, err
}

func initCanonical(si *SessionInit) []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-humanchat-init-v1\x00")
	b.WriteString(si.SessionID)
	b.WriteByte(0)
	b.WriteString(si.SenderAddr)
	b.WriteByte(0)
	b.WriteString(si.RecipientAddr)
	b.Write(si.SenderSignPub)
	b.Write(si.SenderKEMPub)
	b.Write(si.KEMCiphertext)
	return b.Bytes()
}

// InitiateDirectSession establishes a new PQ E2EE direct chat session with recipient.
func InitiateDirectSession(
	sender *addr.Identity,
	recipientAddr string,
	recipientSignPub ed25519.PublicKey,
	recipientKEMPub []byte,
) (*DirectSession, *SessionInit, error) {
	if err := addr.VerifyBinding(recipientAddr, recipientSignPub, recipientKEMPub); err != nil {
		return nil, nil, fmt.Errorf("humanchat: recipient identity mismatch: %w", err)
	}
	var sidBytes [16]byte
	if _, err := rand.Read(sidBytes[:]); err != nil {
		return nil, nil, err
	}
	sid := fmt.Sprintf("hc_%x", sidBytes)
	ct, shared, err := pq.HybridEncapsulate(recipientKEMPub, []byte("vpqn-humanchat-v1:"+sid))
	if err != nil {
		return nil, nil, err
	}
	rootKey, err := kdfDerive(shared, []byte(sid), "root-key")
	if err != nil {
		return nil, nil, err
	}
	chainKey, err := kdfDerive(rootKey, []byte(sid), "initial-chain")
	if err != nil {
		return nil, nil, err
	}
	initMsg := &SessionInit{
		SessionID:     sid,
		SenderAddr:    sender.Address(),
		SenderSignPub: append([]byte(nil), sender.SignPub...),
		SenderKEMPub:  sender.KEMPubBytes(),
		RecipientAddr: recipientAddr,
		KEMCiphertext: ct,
	}
	initMsg.Signature = sender.Sign(initCanonical(initMsg))
	return &DirectSession{
		sessionID:   sid,
		selfID:      sender,
		peerAddr:    recipientAddr,
		peerSignPub: append([]byte(nil), recipientSignPub...),
		rootKey:     rootKey,
		chainKey:    chainKey,
	}, initMsg, nil
}

// AcceptDirectSession verifies SessionInit and derives the matching PQ ratcheting session.
func AcceptDirectSession(recipient *addr.Identity, initMsg *SessionInit) (*DirectSession, error) {
	if initMsg == nil || initMsg.RecipientAddr != recipient.Address() {
		return nil, errors.New("humanchat: session init recipient mismatch")
	}
	if err := addr.VerifyBinding(initMsg.SenderAddr, initMsg.SenderSignPub, initMsg.SenderKEMPub); err != nil {
		return nil, fmt.Errorf("humanchat: sender identity invalid: %w", err)
	}
	if len(initMsg.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(initMsg.SenderSignPub, initCanonical(initMsg), initMsg.Signature) {
		return nil, errors.New("humanchat: session init signature invalid")
	}
	shared, err := recipient.KEM.Decapsulate(initMsg.KEMCiphertext, []byte("vpqn-humanchat-v1:"+initMsg.SessionID))
	if err != nil {
		return nil, err
	}
	rootKey, err := kdfDerive(shared, []byte(initMsg.SessionID), "root-key")
	if err != nil {
		return nil, err
	}
	chainKey, err := kdfDerive(rootKey, []byte(initMsg.SessionID), "initial-chain")
	if err != nil {
		return nil, err
	}
	return &DirectSession{
		sessionID:   initMsg.SessionID,
		selfID:      recipient,
		peerAddr:    initMsg.SenderAddr,
		peerSignPub: append([]byte(nil), initMsg.SenderSignPub...),
		rootKey:     rootKey,
		chainKey:    chainKey,
	}, nil
}

// CurrentChainKeyForTest returns a copy of the active chain key (for forward-secrecy unit assertions).
func (s *DirectSession) CurrentChainKeyForTest() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.chainKey...)
}

// StepPQRatchet performs a fresh Hybrid X25519+ML-KEM-768 key exchange and mixes the new PQ secret
// into the root & chain keys (Post-Compromise Security).
func (s *DirectSession) StepPQRatchet(peerKEMPub []byte) (*PQRatchetStep, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nextEpoch := s.ratchetEpoch + 1
	ctxInfo := fmt.Sprintf("vpqn-humanchat-ratchet:%s:%d", s.sessionID, nextEpoch)
	ct, pqSecret, err := pq.HybridEncapsulate(peerKEMPub, []byte(ctxInfo))
	if err != nil {
		return nil, err
	}
	ikm := append(append([]byte(nil), s.rootKey...), pqSecret...)
	newRoot, err := kdfDerive(ikm, []byte(ctxInfo), "new-root")
	if err != nil {
		return nil, err
	}
	newChain, err := kdfDerive(newRoot, []byte(ctxInfo), "new-chain")
	if err != nil {
		return nil, err
	}
	s.rootKey = newRoot
	s.chainKey = newChain
	s.ratchetEpoch = nextEpoch
	s.sendIndex = 0
	s.recvIndex = 0

	step := &PQRatchetStep{
		SessionID:     s.sessionID,
		RatchetEpoch:  nextEpoch,
		KEMCiphertext: ct,
	}
	step.Signature = s.selfID.Sign(ratchetStepCanonical(step))
	return step, nil
}

// ApplyPQRatchet verifies and applies the peer's Hybrid PQ ratchet step.
func (s *DirectSession) ApplyPQRatchet(step *PQRatchetStep) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if step == nil || step.SessionID != s.sessionID || step.RatchetEpoch != s.ratchetEpoch+1 {
		return errors.New("humanchat: invalid PQ ratchet step epoch or session")
	}
	if len(step.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(s.peerSignPub, ratchetStepCanonical(step), step.Signature) {
		return errors.New("humanchat: PQ ratchet step signature invalid")
	}
	ctxInfo := fmt.Sprintf("vpqn-humanchat-ratchet:%s:%d", s.sessionID, step.RatchetEpoch)
	pqSecret, err := s.selfID.KEM.Decapsulate(step.KEMCiphertext, []byte(ctxInfo))
	if err != nil {
		return err
	}
	ikm := append(append([]byte(nil), s.rootKey...), pqSecret...)
	newRoot, err := kdfDerive(ikm, []byte(ctxInfo), "new-root")
	if err != nil {
		return err
	}
	newChain, err := kdfDerive(newRoot, []byte(ctxInfo), "new-chain")
	if err != nil {
		return err
	}
	s.rootKey = newRoot
	s.chainKey = newChain
	s.ratchetEpoch = step.RatchetEpoch
	s.sendIndex = 0
	s.recvIndex = 0
	return nil
}

func ratchetStepCanonical(st *PQRatchetStep) []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-humanchat-ratchet-step-v1\x00")
	b.WriteString(st.SessionID)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], st.RatchetEpoch)
	b.Write(ep[:])
	b.Write(st.KEMCiphertext)
	return b.Bytes()
}

// EncryptMessage encrypts text + optional VPQN Drop pointer and advances the symmetric chain key
// (immediately discarding the previous message key for forward secrecy).
func (s *DirectSession) EncryptMessage(text string, drop *VPQNDropPointer) (*EncryptedDirectMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nextChain, msgKey, err := kdfChainStep(s.chainKey)
	if err != nil {
		return nil, err
	}
	s.chainKey = nextChain
	idx := s.sendIndex
	s.sendIndex++

	plain, err := json.Marshal(ChatPlaintext{
		Text:   text,
		Drop:   drop,
		SentAt: time.Now().UTC().Unix(),
		Sender: s.selfID.Address(),
	})
	if err != nil {
		return nil, err
	}
	nonce, ct, err := sealGCM(msgKey, plain, directAAD(s.sessionID, s.ratchetEpoch, idx))
	if err != nil {
		return nil, err
	}
	return &EncryptedDirectMessage{
		SessionID:    s.sessionID,
		RatchetEpoch: s.ratchetEpoch,
		MsgIndex:     idx,
		Nonce:        nonce,
		Ciphertext:   ct,
	}, nil
}

// DecryptMessage verifies epoch/index monotonicity, advances the receive chain key, and decrypts.
func (s *DirectSession) DecryptMessage(m *EncryptedDirectMessage) (*ChatPlaintext, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m == nil || m.SessionID != s.sessionID {
		return nil, errors.New("humanchat: message session mismatch")
	}
	if m.RatchetEpoch != s.ratchetEpoch || m.MsgIndex != s.recvIndex {
		return nil, fmt.Errorf("humanchat: out-of-order or replayed message (got epoch=%d idx=%d, want epoch=%d idx=%d)",
			m.RatchetEpoch, m.MsgIndex, s.ratchetEpoch, s.recvIndex)
	}
	nextChain, msgKey, err := kdfChainStep(s.chainKey)
	if err != nil {
		return nil, err
	}
	plain, err := openGCM(msgKey, m.Nonce, m.Ciphertext, directAAD(s.sessionID, m.RatchetEpoch, m.MsgIndex))
	if err != nil {
		return nil, fmt.Errorf("humanchat: decrypt failed: %w", err)
	}
	s.chainKey = nextChain
	s.recvIndex++
	var out ChatPlaintext
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func directAAD(sid string, epoch, idx uint64) []byte {
	return []byte(fmt.Sprintf("vpqn-hc-direct:%s:%d:%d", sid, epoch, idx))
}

func sealGCM(key, plaintext, aad []byte) (nonce, ct []byte, err error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, gcm.Seal(nil, nonce, plaintext, aad), nil
}

func openGCM(key, nonce, ct, aad []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, aad)
}

// --- Group E2EE Chat (Sender Keys + PQ Rekey on Member Removal) ---

type GroupMember struct {
	Address string            `json:"address"`
	SignPub ed25519.PublicKey `json:"sign_pub"`
	KEMPub  []byte            `json:"kem_pub"`
}

type GroupInvite struct {
	GroupID       string            `json:"group_id"`
	GroupName     string            `json:"group_name"`
	Epoch         uint64            `json:"epoch"`
	AdminAddr     string            `json:"admin_addr"`
	AdminSignPub  ed25519.PublicKey `json:"admin_sign_pub"`
	AdminKEMPub   []byte            `json:"admin_kem_pub"`
	TargetAddr    string            `json:"target_addr"`
	KEMCiphertext []byte            `json:"kem_ct"`
	KeyNonce      []byte            `json:"key_nonce"`
	WrappedKey    []byte            `json:"wrapped_key"` // AES-256-GCM wrapped 32-byte epoch group key
	Signature     []byte            `json:"signature"`
}

type EncryptedGroupMessage struct {
	GroupID      string            `json:"group_id"`
	Epoch        uint64            `json:"epoch"`
	SenderAddr   string            `json:"sender_addr"`
	SenderSignPub ed25519.PublicKey `json:"sender_sign_pub"`
	MsgIndex     uint64            `json:"msg_index"`
	Nonce        []byte            `json:"nonce"`
	Ciphertext   []byte            `json:"ciphertext"`
	Signature    []byte            `json:"signature"`
}

type GroupSession struct {
	mu           sync.Mutex
	groupID      string
	groupName    string
	selfID       *addr.Identity
	adminAddr    string
	adminSignPub ed25519.PublicKey
	epoch        uint64
	epochKey     []byte
	members      map[string]GroupMember
	sendSeq      uint64
	seenSeq      map[string]uint64
}

func CreateGroup(admin *addr.Identity, name string, members []GroupMember) (*GroupSession, map[string]*GroupInvite, error) {
	var gidBytes [16]byte
	if _, err := rand.Read(gidBytes[:]); err != nil {
		return nil, nil, err
	}
	gid := fmt.Sprintf("grp_%x", gidBytes)
	epochKey := make([]byte, 32)
	if _, err := rand.Read(epochKey); err != nil {
		return nil, nil, err
	}
	mMap := make(map[string]GroupMember, len(members)+1)
	mMap[admin.Address()] = GroupMember{Address: admin.Address(), SignPub: admin.SignPub, KEMPub: admin.KEMPubBytes()}
	for _, m := range members {
		if err := addr.VerifyBinding(m.Address, m.SignPub, m.KEMPub); err != nil {
			return nil, nil, fmt.Errorf("humanchat: invalid group member %s: %w", m.Address, err)
		}
		mMap[m.Address] = m
	}
	gs := &GroupSession{
		groupID:      gid,
		groupName:    name,
		selfID:       admin,
		adminAddr:    admin.Address(),
		adminSignPub: append([]byte(nil), admin.SignPub...),
		epoch:        1,
		epochKey:     epochKey,
		members:      mMap,
		seenSeq:      make(map[string]uint64),
	}
	invites, err := gs.sealEpochKeysForMembers()
	if err != nil {
		return nil, nil, err
	}
	return gs, invites, nil
}

func (g *GroupSession) sealEpochKeysForMembers() (map[string]*GroupInvite, error) {
	out := make(map[string]*GroupInvite, len(g.members))
	for mAddr, m := range g.members {
		if mAddr == g.selfID.Address() {
			continue
		}
		ctxInfo := fmt.Sprintf("vpqn-group-epoch:%s:%d:%s", g.groupID, g.epoch, mAddr)
		ct, wrapSecret, err := pq.HybridEncapsulate(m.KEMPub, []byte(ctxInfo))
		if err != nil {
			return nil, err
		}
		nonce, wrapped, err := sealGCM(wrapSecret, g.epochKey, []byte(ctxInfo))
		if err != nil {
			return nil, err
		}
		inv := &GroupInvite{
			GroupID:       g.groupID,
			GroupName:     g.groupName,
			Epoch:         g.epoch,
			AdminAddr:     g.selfID.Address(),
			AdminSignPub:  append([]byte(nil), g.selfID.SignPub...),
			AdminKEMPub:   g.selfID.KEMPubBytes(),
			TargetAddr:    mAddr,
			KEMCiphertext: ct,
			KeyNonce:      nonce,
			WrappedKey:    wrapped,
		}
		inv.Signature = g.selfID.Sign(inviteCanonical(inv))
		out[mAddr] = inv
	}
	return out, nil
}

func inviteCanonical(inv *GroupInvite) []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-group-invite-v1\x00")
	b.WriteString(inv.GroupID)
	b.WriteByte(0)
	b.WriteString(inv.GroupName)
	var ep [8]byte
	binary.BigEndian.PutUint64(ep[:], inv.Epoch)
	b.Write(ep[:])
	b.WriteString(inv.AdminAddr)
	b.WriteString(inv.TargetAddr)
	b.Write(inv.KEMCiphertext)
	b.Write(inv.KeyNonce)
	b.Write(inv.WrappedKey)
	return b.Bytes()
}

func JoinGroup(member *addr.Identity, inv *GroupInvite) (*GroupSession, error) {
	if inv == nil || inv.TargetAddr != member.Address() {
		return nil, errors.New("humanchat: invite target mismatch")
	}
	if err := addr.VerifyBinding(inv.AdminAddr, inv.AdminSignPub, inv.AdminKEMPub); err != nil {
		return nil, err
	}
	if len(inv.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(inv.AdminSignPub, inviteCanonical(inv), inv.Signature) {
		return nil, errors.New("humanchat: invalid group invite signature")
	}
	ctxInfo := fmt.Sprintf("vpqn-group-epoch:%s:%d:%s", inv.GroupID, inv.Epoch, member.Address())
	wrapSecret, err := member.KEM.Decapsulate(inv.KEMCiphertext, []byte(ctxInfo))
	if err != nil {
		return nil, err
	}
	epochKey, err := openGCM(wrapSecret, inv.KeyNonce, inv.WrappedKey, []byte(ctxInfo))
	if err != nil {
		return nil, err
	}
	return &GroupSession{
		groupID:      inv.GroupID,
		groupName:    inv.GroupName,
		selfID:       member,
		adminAddr:    inv.AdminAddr,
		adminSignPub: append([]byte(nil), inv.AdminSignPub...),
		epoch:        inv.Epoch,
		epochKey:     epochKey,
		members:      make(map[string]GroupMember),
		seenSeq:      make(map[string]uint64),
	}, nil
}

// RemoveMemberAndRekey removes memberAddr and immediately rotates to a fresh PQ-distributed
// epoch key ONLY for remaining members.
func (g *GroupSession) RemoveMemberAndRekey(memberAddr string) (map[string]*GroupInvite, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.selfID.Address() != g.adminAddr {
		return nil, errors.New("humanchat: only group admin can rekey")
	}
	delete(g.members, memberAddr)
	g.epoch++
	g.sendSeq = 0
	g.seenSeq = make(map[string]uint64)
	newKey := make([]byte, 32)
	if _, err := rand.Read(newKey); err != nil {
		return nil, err
	}
	g.epochKey = newKey
	return g.sealEpochKeysForMembers()
}

// ApplyRekey installs a new verified epoch key distributed by the group admin.
func (g *GroupSession) ApplyRekey(member *addr.Identity, inv *GroupInvite) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if inv == nil || inv.GroupID != g.groupID || inv.Epoch <= g.epoch || inv.TargetAddr != member.Address() {
		return errors.New("humanchat: invalid rekey invite")
	}
	if !bytes.Equal(inv.AdminSignPub, g.adminSignPub) ||
		!ed25519.Verify(g.adminSignPub, inviteCanonical(inv), inv.Signature) {
		return errors.New("humanchat: rekey admin signature invalid")
	}
	ctxInfo := fmt.Sprintf("vpqn-group-epoch:%s:%d:%s", inv.GroupID, inv.Epoch, member.Address())
	wrapSecret, err := member.KEM.Decapsulate(inv.KEMCiphertext, []byte(ctxInfo))
	if err != nil {
		return err
	}
	newKey, err := openGCM(wrapSecret, inv.KeyNonce, inv.WrappedKey, []byte(ctxInfo))
	if err != nil {
		return err
	}
	g.epoch = inv.Epoch
	g.epochKey = newKey
	g.sendSeq = 0
	g.seenSeq = make(map[string]uint64)
	return nil
}

func (g *GroupSession) EncryptGroupMessage(text string, drop *VPQNDropPointer) (*EncryptedGroupMessage, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sendSeq++
	idx := g.sendSeq
	msgKey, err := kdfDerive(g.epochKey, []byte(fmt.Sprintf("%s:%d:%s:%d", g.groupID, g.epoch, g.selfID.Address(), idx)), "group-msg")
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(ChatPlaintext{
		Text:   text,
		Drop:   drop,
		SentAt: time.Now().UTC().Unix(),
		Sender: g.selfID.Address(),
	})
	if err != nil {
		return nil, err
	}
	aad := []byte(fmt.Sprintf("vpqn-hc-grp:%s:%d:%s:%d", g.groupID, g.epoch, g.selfID.Address(), idx))
	nonce, ct, err := sealGCM(msgKey, plain, aad)
	if err != nil {
		return nil, err
	}
	msg := &EncryptedGroupMessage{
		GroupID:       g.groupID,
		Epoch:         g.epoch,
		SenderAddr:    g.selfID.Address(),
		SenderSignPub: append([]byte(nil), g.selfID.SignPub...),
		MsgIndex:      idx,
		Nonce:         nonce,
		Ciphertext:    ct,
	}
	msg.Signature = g.selfID.Sign(groupMsgCanonical(msg))
	return msg, nil
}

func (g *GroupSession) DecryptGroupMessage(m *EncryptedGroupMessage) (*ChatPlaintext, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if m == nil || m.GroupID != g.groupID || m.Epoch != g.epoch {
		return nil, fmt.Errorf("humanchat: group/epoch mismatch (msg epoch=%d, local epoch=%d)", m.Epoch, g.epoch)
	}
	if len(m.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(m.SenderSignPub, groupMsgCanonical(m), m.Signature) {
		return nil, errors.New("humanchat: group message signature invalid")
	}
	if prev := g.seenSeq[m.SenderAddr]; m.MsgIndex <= prev {
		return nil, errors.New("humanchat: replayed group message index")
	}
	msgKey, err := kdfDerive(g.epochKey, []byte(fmt.Sprintf("%s:%d:%s:%d", g.groupID, g.epoch, m.SenderAddr, m.MsgIndex)), "group-msg")
	if err != nil {
		return nil, err
	}
	aad := []byte(fmt.Sprintf("vpqn-hc-grp:%s:%d:%s:%d", g.groupID, g.epoch, m.SenderAddr, m.MsgIndex))
	plain, err := openGCM(msgKey, m.Nonce, m.Ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("humanchat: decrypt group message failed: %w", err)
	}
	g.seenSeq[m.SenderAddr] = m.MsgIndex
	var out ChatPlaintext
	if err := json.Unmarshal(plain, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func groupMsgCanonical(m *EncryptedGroupMessage) []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-group-msg-v1\x00")
	b.WriteString(m.GroupID)
	var nums [16]byte
	binary.BigEndian.PutUint64(nums[0:8], m.Epoch)
	binary.BigEndian.PutUint64(nums[8:16], m.MsgIndex)
	b.Write(nums[:])
	b.WriteString(m.SenderAddr)
	b.Write(m.Nonce)
	b.Write(m.Ciphertext)
	return b.Bytes()
}

// --- Zero-Exposed-Port *.vpqn Transport Integration ---

type ChatInbox struct {
	pub      *service.Publisher
	mu       sync.Mutex
	messages []*EncryptedGroupMessage
}

func (c *ChatInbox) ListeningPorts() int { return c.pub.ListeningPorts() }
func (c *ChatInbox) Close() error        { return c.pub.Close() }
func (c *ChatInbox) DrainMessages() []*EncryptedGroupMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.messages
	c.messages = nil
	return out
}

// ExposeChatInbox publishes a zero-exposed-port human_chat inbox over a 3-hop *.vpqn circuit.
func ExposeChatInbox(ctx context.Context, self *addr.Identity, path []onion.HopSpec, allowlist []GroupMember) (*ChatInbox, error) {
	allowPubs := make([]ed25519.PublicKey, 0, len(allowlist))
	for _, m := range allowlist {
		allowPubs = append(allowPubs, m.SignPub)
	}
	inbox := &ChatInbox{}
	pub, err := service.Expose(ctx, service.ExposeConfig{
		Identity:    self,
		Path:        path,
		ServiceKind: service.KindHumanChat,
		Profile:     safety.ProfileTypedAPI,
		AccessMode:  service.AccessAllowlist,
		OwnerPub:    self.SignPub,
		Allowlist:   allowPubs,
		Handler: func(ctx context.Context, req service.Envelope) (service.Envelope, error) {
			var gm EncryptedGroupMessage
			if err := json.Unmarshal(req.Payload, &gm); err != nil {
				return service.Envelope{Status: 400, Error: "invalid human_chat frame"}, nil
			}
			inbox.mu.Lock()
			inbox.messages = append(inbox.messages, &gm)
			inbox.mu.Unlock()
			return service.Envelope{
				Kind:        service.KindHumanChat,
				Status:      200,
				ContentType: "application/json",
				Payload:     []byte(`{"delivered":true}`),
			}, nil
		},
	})
	if err != nil {
		return nil, err
	}
	inbox.pub = pub
	return inbox, nil
}

// SendGroupMessageOverVPQN delivers an E2EE group message over a 3-hop *.vpqn circuit.
func SendGroupMessageOverVPQN(ctx context.Context, sender *addr.Identity, path []onion.HopSpec, recipientAddr string, msg *EncryptedGroupMessage) error {
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	cli := service.NewClient(service.ClientConfig{Identity: sender, Path: path})
	_, err = cli.Visit(ctx, recipientAddr, service.Envelope{
		Kind:        service.KindHumanChat,
		Action:      "deliver_group_msg",
		ContentType: "application/json",
		Payload:     payload,
	})
	return err
}
