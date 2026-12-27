package world

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/safety"
)

var (
	// ErrPortalReplayDetected is returned fail-closed whenever a portal handoff token
	// or anti-duplication nullifier is replayed or claimed more than once.
	ErrPortalReplayDetected = errors.New("world: portal replay/duplication attack blocked (nullifier already consumed)")
	// ErrCharacterAlreadyLocked is returned when a character already has an in-flight portal lock.
	ErrCharacterAlreadyLocked = errors.New("world: character already locked in-flight for portal transfer")
)

// InventoryItem represents one fungible or unique item carried across world shards.
type InventoryItem struct {
	ItemID         string `json:"item_id"`
	TemplateID     string `json:"template_id"`
	Quantity       uint64 `json:"quantity"`
	ProvenanceHash string `json:"provenance_hash,omitempty"`
}

// CharacterState is the complete portable player state transferred across a cross-shard
// Starport / World Portal (Character, Inventory, Reputation, and Credits).
type CharacterState struct {
	CharacterID  string            `json:"character_id"`
	PlayerPub    ed25519.PublicKey `json:"player_pub"`
	Name         string            `json:"name"`
	PosX         float64           `json:"pos_x"`
	PosY         float64           `json:"pos_y"`
	PosZ         float64           `json:"pos_z"`
	Stats        map[string]int64  `json:"stats,omitempty"`
	Inventory    []InventoryItem   `json:"inventory,omitempty"`
	Reputation   map[string]int64  `json:"reputation,omitempty"`
	CreditsMicro uint64            `json:"credits_micro"`
}

// Clone returns a deep copy of CharacterState so concurrent shards cannot alias maps/slices.
func (c CharacterState) Clone() CharacterState {
	cp := c
	cp.PlayerPub = append([]byte(nil), c.PlayerPub...)
	if c.Stats != nil {
		cp.Stats = make(map[string]int64, len(c.Stats))
		for k, v := range c.Stats {
			cp.Stats[k] = v
		}
	}
	if c.Inventory != nil {
		cp.Inventory = append([]InventoryItem(nil), c.Inventory...)
	}
	if c.Reputation != nil {
		cp.Reputation = make(map[string]int64, len(c.Reputation))
		for k, v := range c.Reputation {
			cp.Reputation[k] = v
		}
	}
	return cp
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

func validateCoords(x, y, z float64) error {
	if math.IsNaN(x) || math.IsInf(x, 0) ||
		math.IsNaN(y) || math.IsInf(y, 0) ||
		math.IsNaN(z) || math.IsInf(z, 0) {
		return errors.New("world: non-finite (NaN/Inf) coordinates refused")
	}
	return nil
}

func canonicalFloat64Bits(v float64) uint64 {
	if v == 0 {
		return 0 // normalize -0.0 to +0.0
	}
	return math.Float64bits(v)
}

// CanonicalStateHash computes a deterministic length-prefixed SHA-256 commitment over all portable
// character, position (PosX/PosY/PosZ normalized -0.0 -> +0.0), inventory, reputation, and balance fields.
func (c CharacterState) CanonicalStateHash() [32]byte {
	var b bytes.Buffer
	b.WriteString("vpqn-world-char-state-v3\x00")
	writeLenStr(&b, c.CharacterID)
	writeLenBytes(&b, c.PlayerPub)
	writeLenStr(&b, c.Name)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], canonicalFloat64Bits(c.PosX))
	b.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], canonicalFloat64Bits(c.PosY))
	b.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], canonicalFloat64Bits(c.PosZ))
	b.Write(u64[:])
	binary.BigEndian.PutUint64(u64[:], c.CreditsMicro)
	b.Write(u64[:])

	writeSortedMap := func(tag string, m map[string]int64) {
		writeLenStr(&b, tag)
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var cnt [4]byte
		binary.BigEndian.PutUint32(cnt[:], uint32(len(keys)))
		b.Write(cnt[:])
		for _, k := range keys {
			writeLenStr(&b, k)
			binary.BigEndian.PutUint64(u64[:], uint64(m[k]))
			b.Write(u64[:])
		}
	}
	writeSortedMap("stats", c.Stats)
	writeSortedMap("rep", c.Reputation)

	writeLenStr(&b, "inv")
	items := append([]InventoryItem(nil), c.Inventory...)
	sort.Slice(items, func(i, j int) bool {
		if items[i].ItemID != items[j].ItemID {
			return items[i].ItemID < items[j].ItemID
		}
		return items[i].TemplateID < items[j].TemplateID
	})
	var icnt [4]byte
	binary.BigEndian.PutUint32(icnt[:], uint32(len(items)))
	b.Write(icnt[:])
	for _, it := range items {
		writeLenStr(&b, it.ItemID)
		writeLenStr(&b, it.TemplateID)
		binary.BigEndian.PutUint64(u64[:], it.Quantity)
		b.Write(u64[:])
		writeLenStr(&b, it.ProvenanceHash)
	}
	return sha256.Sum256(b.Bytes())
}

// PortalHandoffToken is a dual-signed (Source Shard + Player) cross-shard transfer token
// carrying Character/Inventory/Reputation state and a unique anti-duplication Nullifier.
type PortalHandoffToken struct {
	TokenID         string            `json:"token_id"`
	TransferNonce   [32]byte          `json:"transfer_nonce"`
	Nullifier       [32]byte          `json:"nullifier"`
	SourceAlias     string            `json:"source_alias"`
	SourceShardAddr string            `json:"source_shard_addr"`
	SourceSignPub   ed25519.PublicKey `json:"source_sign_pub"`
	SourceKEMPub    []byte            `json:"source_kem_pub"`
	DestAlias       string            `json:"dest_alias"`
	DestShardAddr   string            `json:"dest_shard_addr"`
	PlayerPub       ed25519.PublicKey `json:"player_pub"`
	Character       CharacterState    `json:"character"`
	StateHash       [32]byte          `json:"state_hash"`
	LockEpoch       uint64            `json:"lock_epoch"`
	IssuedAt        int64             `json:"issued_at"`
	ExpiresAt       int64             `json:"expires_at"`
	PortalFeeMicro  uint64            `json:"portal_fee_micro,omitempty"`
	SourceSignature []byte            `json:"source_signature"`
	PlayerSignature []byte            `json:"player_signature"`
}

// ComputePortalNullifier deterministically derives the single-use anti-duplication nullifier.
func ComputePortalNullifier(sourceShardAddr, characterID string, nonce, stateHash [32]byte) [32]byte {
	var b bytes.Buffer
	b.WriteString("vpqn-portal-nullifier-v2\x00")
	writeLenStr(&b, strings.ToLower(strings.TrimSpace(sourceShardAddr)))
	writeLenStr(&b, characterID)
	b.Write(nonce[:])
	b.Write(stateHash[:])
	return sha256.Sum256(b.Bytes())
}

func (t *PortalHandoffToken) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-portal-handoff-v2\x00")
	writeLenStr(&b, t.TokenID)
	b.Write(t.TransferNonce[:])
	b.Write(t.Nullifier[:])
	writeLenStr(&b, t.SourceAlias)
	writeLenStr(&b, t.SourceShardAddr)
	writeLenBytes(&b, t.SourceSignPub)
	writeLenBytes(&b, t.SourceKEMPub)
	writeLenStr(&b, t.DestAlias)
	writeLenStr(&b, t.DestShardAddr)
	writeLenBytes(&b, t.PlayerPub)
	writeLenStr(&b, t.Character.CharacterID)
	b.Write(t.StateHash[:])
	var nums [32]byte
	binary.BigEndian.PutUint64(nums[0:8], t.LockEpoch)
	binary.BigEndian.PutUint64(nums[8:16], uint64(t.IssuedAt))
	binary.BigEndian.PutUint64(nums[16:24], uint64(t.ExpiresAt))
	binary.BigEndian.PutUint64(nums[24:32], t.PortalFeeMicro)
	b.Write(nums[:])
	return b.Bytes()
}

// SignPortalHandoffToken constructs a dual-signed PortalHandoffToken committing that
// sourceShard froze charState for exclusive transfer to destShardAddr.
func SignPortalHandoffToken(
	sourceShard *addr.Identity,
	sourceAlias string,
	destShardAddr string,
	destAlias string,
	playerID *addr.Identity,
	charState CharacterState,
	lockEpoch uint64,
	portalFeeMicro uint64,
	now time.Time,
	ttl time.Duration,
) (*PortalHandoffToken, error) {
	if sourceShard == nil || playerID == nil {
		return nil, errors.New("world: nil source shard or player identity")
	}
	if err := addr.ValidateSyntax(destShardAddr); err != nil {
		return nil, fmt.Errorf("world: invalid dest shard address: %w", err)
	}
	if strings.EqualFold(sourceShard.Address(), destShardAddr) {
		return nil, errors.New("world: source and destination shards must differ")
	}
	if strings.TrimSpace(charState.CharacterID) == "" {
		return nil, errors.New("world: character_id is required")
	}
	if !bytes.Equal(charState.PlayerPub, playerID.SignPub) {
		return nil, errors.New("world: character owner pubkey does not match player identity")
	}
	if err := validateCoords(charState.PosX, charState.PosY, charState.PosZ); err != nil {
		return nil, err
	}
	if ttl <= 0 {
		return nil, errors.New("world: portal token ttl must be positive")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	stateHash := charState.CanonicalStateHash()
	nullifier := ComputePortalNullifier(sourceShard.Address(), charState.CharacterID, nonce, stateHash)
	if now.IsZero() {
		now = time.Now()
	}
	tok := &PortalHandoffToken{
		TokenID:         "ptok-" + hex.EncodeToString(nullifier[:12]),
		TransferNonce:   nonce,
		Nullifier:       nullifier,
		SourceAlias:     strings.ToLower(strings.TrimSpace(sourceAlias)),
		SourceShardAddr: sourceShard.Address(),
		SourceSignPub:   append([]byte(nil), sourceShard.SignPub...),
		SourceKEMPub:    append([]byte(nil), sourceShard.KEMPubBytes()...),
		DestAlias:       strings.ToLower(strings.TrimSpace(destAlias)),
		DestShardAddr:   strings.ToLower(strings.TrimSpace(destShardAddr)),
		PlayerPub:       append([]byte(nil), playerID.SignPub...),
		Character:       charState.Clone(),
		StateHash:       stateHash,
		LockEpoch:       lockEpoch,
		IssuedAt:        now.UTC().Unix(),
		ExpiresAt:       now.UTC().Add(ttl).Unix(),
		PortalFeeMicro:  portalFeeMicro,
	}
	payload := tok.canonicalPayload()
	tok.SourceSignature = sourceShard.Sign(payload)
	tok.PlayerSignature = playerID.Sign(payload)
	return tok, nil
}

// Verify checks CRL revocation, self-certifying source shard binding, state hash integrity,
// nullifier derivation, validity window, and BOTH Ed25519 signatures (Source Shard + Player).
func (t *PortalHandoffToken) Verify(crl *safety.RevocationList, now time.Time) error {
	if t == nil {
		return errors.New("world: nil portal handoff token")
	}
	if crl != nil {
		if crl.IsRevoked(t.SourceShardAddr, t.SourceSignPub) {
			return fmt.Errorf("world: source shard %s is revoked in CRL", t.SourceShardAddr)
		}
		if crl.IsRevoked(t.DestShardAddr, nil) {
			return fmt.Errorf("world: destination shard %s is revoked in CRL", t.DestShardAddr)
		}
		if crl.IsRevoked("", t.PlayerPub) {
			return errors.New("world: player key is revoked in CRL")
		}
	}
	if err := addr.VerifyBinding(t.SourceShardAddr, t.SourceSignPub, t.SourceKEMPub); err != nil {
		return fmt.Errorf("world: source shard binding invalid: %w", err)
	}
	if err := addr.ValidateSyntax(t.DestShardAddr); err != nil {
		return fmt.Errorf("world: dest shard address invalid: %w", err)
	}
	if len(t.PlayerPub) != ed25519.PublicKeySize || !bytes.Equal(t.PlayerPub, t.Character.PlayerPub) {
		return errors.New("world: portal token player key mismatch")
	}
	if err := validateCoords(t.Character.PosX, t.Character.PosY, t.Character.PosZ); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now()
	}
	ts := now.UTC().Unix()
	if t.ExpiresAt <= t.IssuedAt || ts > t.ExpiresAt || ts < t.IssuedAt-300 {
		return errors.New("world: portal handoff token expired or not yet valid")
	}
	wantState := t.Character.CanonicalStateHash()
	if subtle.ConstantTimeCompare(t.StateHash[:], wantState[:]) != 1 {
		return errors.New("world: character/inventory/reputation state tampered (state_hash mismatch)")
	}
	wantNull := ComputePortalNullifier(t.SourceShardAddr, t.Character.CharacterID, t.TransferNonce, t.StateHash)
	if subtle.ConstantTimeCompare(t.Nullifier[:], wantNull[:]) != 1 {
		return errors.New("world: portal nullifier derivation mismatch")
	}
	payload := t.canonicalPayload()
	if len(t.SourceSignature) != ed25519.SignatureSize || !ed25519.Verify(t.SourceSignPub, payload, t.SourceSignature) {
		return errors.New("world: source shard portal signature invalid")
	}
	if len(t.PlayerSignature) != ed25519.SignatureSize || !ed25519.Verify(t.PlayerPub, payload, t.PlayerSignature) {
		return errors.New("world: player portal authorization signature invalid")
	}
	return nil
}

// PortalLockState tracks the lifecycle of an anti-duplication portal nullifier.
type PortalLockState string

const (
	LockStateExportLocked PortalLockState = "EXPORT_LOCKED"
	LockStateImported     PortalLockState = "IMPORTED_CONSUMED"
	LockStateRolledBack   PortalLockState = "ROLLED_BACK_EXPIRED"
)

// LockProof is a validator-signed proof from the anti-duplication PortalLockLedger
// attesting that a character export has been atomically locked for transfer.
type LockProof struct {
	ChainID      string            `json:"chain_id"`
	Nullifier    [32]byte          `json:"nullifier"`
	CharacterID  string            `json:"character_id"`
	SourceShard  string            `json:"source_shard"`
	DestShard    string            `json:"dest_shard"`
	LockSeq      uint64            `json:"lock_seq"`
	LockedAt     int64             `json:"locked_at"`
	ValidatorPub ed25519.PublicKey `json:"validator_pub"`
	Signature    []byte            `json:"signature"`
}

func (lp LockProof) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-portal-lock-proof-v1\x00")
	b.WriteString(lp.ChainID)
	b.WriteByte(0)
	b.Write(lp.Nullifier[:])
	b.WriteString(lp.CharacterID)
	b.WriteByte(0)
	b.WriteString(lp.SourceShard)
	b.WriteByte(0)
	b.WriteString(lp.DestShard)
	b.WriteByte(0)
	var nums [16]byte
	binary.BigEndian.PutUint64(nums[0:8], lp.LockSeq)
	binary.BigEndian.PutUint64(nums[8:16], uint64(lp.LockedAt))
	b.Write(nums[:])
	return b.Bytes()
}

// ImportReceipt confirms atomic one-time consumption of a portal lock on the destination shard.
type ImportReceipt struct {
	Nullifier      [32]byte `json:"nullifier"`
	CharacterID    string   `json:"character_id"`
	DestShard      string   `json:"dest_shard"`
	LockSeq        uint64   `json:"lock_seq"`
	ImportedAt     int64    `json:"imported_at"`
	ValidatorSig   []byte   `json:"validator_sig"`
}

// PortalBundle is the complete payload a player presents to Planet Shard B upon crossing a portal.
type PortalBundle struct {
	Token     *PortalHandoffToken `json:"token"`
	LockProof LockProof           `json:"lock_proof"`
}

// PortalLockLedger enforces atomic single-use cross-shard locks so no player, item,
// or balance can ever be duplicated across federated world shards.
type PortalLockLedger interface {
	LockExport(token *PortalHandoffToken, now time.Time) (LockProof, error)
	ClaimImport(token *PortalHandoffToken, proof LockProof, destShard *addr.Identity, now time.Time) (ImportReceipt, error)
	RollbackExpiredExport(token *PortalHandoffToken, now time.Time) error
	State(nullifier [32]byte) (PortalLockState, bool)
}

type lockEntry struct {
	state       PortalLockState
	characterID string
	sourceShard string
	destShard   string
	expiresAt   int64
	lockSeq     uint64
}

// MemoryPortalLockLedger is a thread-safe, race-free reference implementation of PortalLockLedger
// mirroring vpqn-ledger's nullifier set and atomic state transitions.
type MemoryPortalLockLedger struct {
	mu           sync.Mutex
	chainID      string
	validatorPub ed25519.PublicKey
	validatorPrv ed25519.PrivateKey
	crl          *safety.RevocationList
	nextSeq      uint64
	byNullifier  map[[32]byte]*lockEntry
	activeChar   map[string][32]byte // characterID -> active in-flight nullifier
}

// NewMemoryPortalLockLedger creates a new anti-duplication portal lock ledger.
func NewMemoryPortalLockLedger(crl *safety.RevocationList) (*MemoryPortalLockLedger, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &MemoryPortalLockLedger{
		chainID:      "quantnet-testnet-v1",
		validatorPub: pub,
		validatorPrv: priv,
		crl:          crl,
		byNullifier:  make(map[[32]byte]*lockEntry),
		activeChar:   make(map[string][32]byte),
	}, nil
}

// LockExport atomically locks an exported character's nullifier on the ledger.
func (l *MemoryPortalLockLedger) LockExport(token *PortalHandoffToken, now time.Time) (LockProof, error) {
	if err := token.Verify(l.crl, now); err != nil {
		return LockProof{}, err
	}
	if now.IsZero() {
		now = time.Now()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if _, exists := l.byNullifier[token.Nullifier]; exists {
		return LockProof{}, ErrPortalReplayDetected
	}
	if prevNull, busy := l.activeChar[token.Character.CharacterID]; busy {
		if prev := l.byNullifier[prevNull]; prev != nil && prev.state == LockStateExportLocked {
			return LockProof{}, ErrCharacterAlreadyLocked
		}
	}
	l.nextSeq++
	seq := l.nextSeq
	l.byNullifier[token.Nullifier] = &lockEntry{
		state:       LockStateExportLocked,
		characterID: token.Character.CharacterID,
		sourceShard: token.SourceShardAddr,
		destShard:   token.DestShardAddr,
		expiresAt:   token.ExpiresAt,
		lockSeq:     seq,
	}
	l.activeChar[token.Character.CharacterID] = token.Nullifier

	lp := LockProof{
		ChainID:      l.chainID,
		Nullifier:    token.Nullifier,
		CharacterID:  token.Character.CharacterID,
		SourceShard:  token.SourceShardAddr,
		DestShard:    token.DestShardAddr,
		LockSeq:      seq,
		LockedAt:     now.UTC().Unix(),
		ValidatorPub: append([]byte(nil), l.validatorPub...),
	}
	lp.Signature = ed25519.Sign(l.validatorPrv, lp.canonicalPayload())
	return lp, nil
}

// ClaimImport atomically consumes the export lock for destShard. Any replay or concurrent
// duplicate attempt fails closed with ErrPortalReplayDetected.
func (l *MemoryPortalLockLedger) ClaimImport(token *PortalHandoffToken, proof LockProof, destShard *addr.Identity, now time.Time) (ImportReceipt, error) {
	if destShard == nil {
		return ImportReceipt{}, errors.New("world: nil destination shard identity")
	}
	if err := token.Verify(l.crl, now); err != nil {
		return ImportReceipt{}, err
	}
	if !strings.EqualFold(destShard.Address(), token.DestShardAddr) {
		return ImportReceipt{}, errors.New("world: portal token destination shard mismatch")
	}
	if subtle.ConstantTimeCompare(proof.Nullifier[:], token.Nullifier[:]) != 1 {
		return ImportReceipt{}, errors.New("world: lock proof nullifier mismatch")
	}
	if !bytes.Equal(proof.ValidatorPub, l.validatorPub) || len(proof.Signature) != ed25519.SignatureSize || !ed25519.Verify(l.validatorPub, proof.canonicalPayload(), proof.Signature) {
		return ImportReceipt{}, errors.New("world: lock proof validator signature invalid")
	}
	if now.IsZero() {
		now = time.Now()
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	entry, ok := l.byNullifier[token.Nullifier]
	if !ok {
		return ImportReceipt{}, errors.New("world: unknown portal lock nullifier (no export lock on ledger)")
	}
	if entry.state != LockStateExportLocked {
		return ImportReceipt{}, ErrPortalReplayDetected
	}
	if !strings.EqualFold(entry.destShard, destShard.Address()) || entry.characterID != token.Character.CharacterID {
		return ImportReceipt{}, errors.New("world: portal lock entry mismatch")
	}
	if now.UTC().Unix() > entry.expiresAt {
		return ImportReceipt{}, errors.New("world: portal lock expired before import")
	}

	// Atomically consume forever!
	entry.state = LockStateImported
	delete(l.activeChar, entry.characterID)

	rec := ImportReceipt{
		Nullifier:   token.Nullifier,
		CharacterID: entry.characterID,
		DestShard:   destShard.Address(),
		LockSeq:     entry.lockSeq,
		ImportedAt:  now.UTC().Unix(),
	}
	var msg bytes.Buffer
	msg.WriteString("vpqn-portal-import-receipt-v1\x00")
	msg.Write(rec.Nullifier[:])
	msg.WriteString(rec.DestShard)
	rec.ValidatorSig = ed25519.Sign(l.validatorPrv, msg.Bytes())
	return rec, nil
}

// RollbackExpiredExport unlocks an expired, never-imported character transfer.
func (l *MemoryPortalLockLedger) RollbackExpiredExport(token *PortalHandoffToken, now time.Time) error {
	if token == nil {
		return errors.New("world: nil token")
	}
	if now.IsZero() {
		now = time.Now()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	entry, ok := l.byNullifier[token.Nullifier]
	if !ok {
		return errors.New("world: unknown portal lock")
	}
	if entry.state != LockStateExportLocked {
		return errors.New("world: cannot rollback already consumed or rolled-back portal lock")
	}
	if now.UTC().Unix() <= entry.expiresAt {
		return errors.New("world: cannot rollback unexpired portal lock")
	}
	entry.state = LockStateRolledBack
	delete(l.activeChar, entry.characterID)
	return nil
}

// State returns the current anti-duplication state of a portal nullifier.
func (l *MemoryPortalLockLedger) State(nullifier [32]byte) (PortalLockState, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.byNullifier[nullifier]
	if !ok {
		return "", false
	}
	return e.state, true
}
