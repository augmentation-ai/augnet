package world

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/swarm"
)

func TestWorldProvenanceManifestAnd10000BPSRoyaltySplits(t *testing.T) {
	shardID, _ := addr.GenerateIdentity()
	modderID, _ := addr.GenerateIdentity()

	splits := []RoyaltySplit{
		{RecipientID: "tatooine-host", RecipientAddr: shardID.Address(), Role: "world_host", BPS: 4500},
		{RecipientID: "open-engine", Role: "engine_creator", BPS: 2500, ProvenanceHash: "blake3:engine-v1"},
		{RecipientID: "desert-modder", RecipientAddr: modderID.Address(), Role: "planet_modder", BPS: 2000, ProvenanceHash: "blake3:tatooine-mod"},
		{RecipientID: "sound-artist", Role: "asset_artist", BPS: 1000, ProvenanceHash: "blake3:cantina-audio"},
	}

	m, err := SignWorldManifest(shardID, ManifestConfig{
		WorldAlias:     "tatooine.vpqn",
		GameID:         "swkotg-federated",
		RulesetVersion: "v1.0.0",
		AccessMode:     "allowlist",
		Mods: []ModAssetEntry{
			{
				ModID:        "mod-mos-eisley-01",
				Name:         "Mos Eisley Starport Pack",
				Version:      "1.2.0",
				SwarmAssetID: "blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				LicenseID:    "CC-BY-SA-4.0",
				CreatorAddr:  modderID.Address(),
			},
		},
		RoyaltySplits: splits,
	})
	if err != nil {
		t.Fatalf("SignWorldManifest: %v", err)
	}
	if err := m.Verify(nil); err != nil {
		t.Fatalf("manifest.Verify: %v", err)
	}

	// Verify exact zero-rounding-loss ledger receipt allocation.
	rec, err := m.BuildWorldRoyaltyReceipt(2003, "testnet_credits", "portal:tx-01")
	if err != nil {
		t.Fatalf("BuildWorldRoyaltyReceipt: %v", err)
	}
	var sum uint64
	for _, a := range rec.Allocations {
		sum += a.Microcredits
	}
	if sum != 2003 {
		t.Fatalf("expected zero rounding loss total 2003, got %d", sum)
	}

	// Splits not summing to 10,000 bps MUST fail closed.
	badSplits := append([]RoyaltySplit(nil), splits...)
	badSplits[3].BPS = 999
	if _, err := SignWorldManifest(shardID, ManifestConfig{
		WorldAlias:     "tatooine.vpqn",
		GameID:         "swkotg-federated",
		RulesetVersion: "v1.0.0",
		RoyaltySplits:  badSplits,
	}); err == nil {
		t.Fatalf("expected royalty splits summing to 9999 bps to fail")
	}

	// Missing lawful license on a mod MUST fail closed.
	if _, err := SignWorldManifest(shardID, ManifestConfig{
		WorldAlias:     "tatooine.vpqn",
		GameID:         "swkotg-federated",
		RulesetVersion: "v1.0.0",
		Mods: []ModAssetEntry{
			{ModID: "mod-bad", Name: "Unlicensed", Version: "1.0", SwarmAssetID: "blake3:abc", LicenseID: ""},
		},
		RoyaltySplits: splits,
	}); err == nil {
		t.Fatalf("expected mod without lawful license_id to fail closed")
	}
}

func TestPQUDPTransportAllowlistReplayWindowAndHighThroughputTicks(t *testing.T) {
	// 1. Unit-test sliding 64-packet ReplayWindow (tolerates reordering, blocks duplicates & stale packets).
	var rw ReplayWindow
	for _, seq := range []uint64{1, 3, 2, 5, 4, 70, 69} {
		if !rw.Accept(seq) {
			t.Fatalf("ReplayWindow unexpectedly rejected valid seq=%d", seq)
		}
	}
	for _, dup := range []uint64{2, 5, 70, 69, 1} {
		if rw.Accept(dup) {
			t.Fatalf("ReplayWindow unexpectedly accepted replayed/stale seq=%d", dup)
		}
	}

	// 2. Live 1-RTT PQ UDP allowlist enforcement + high-throughput burst (zero port-forwarding).
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	aliases := addr.NewAliasBook()
	broker := NewUDPBroker(nil)
	owner, _ := addr.GenerateIdentity()
	playerAllowed, _ := addr.GenerateIdentity()
	stranger, _ := addr.GenerateIdentity()

	shard, err := StartWorldShard(ShardConfig{
		WorldAlias:     "endor.vpqn",
		GameID:         "swkotg-federated",
		RulesetVersion: "v1.0.0",
		AccessMode:     "allowlist",
		OwnerPub:       owner.SignPub,
		Allowlist:      []ed25519.PublicKey{playerAllowed.SignPub},
		RoyaltySplits:  []RoyaltySplit{{RecipientID: "host", Role: "world_host", BPS: 10000}},
		Aliases:        aliases,
		Broker:         broker,
	})
	if err != nil {
		t.Fatalf("StartWorldShard endor: %v", err)
	}
	defer shard.Close()

	if err := shard.SpawnPlayer(CharacterState{
		CharacterID: "char-scout-01",
		PlayerPub:   playerAllowed.SignPub,
		Name:        "Wicket",
	}); err != nil {
		t.Fatalf("SpawnPlayer: %v", err)
	}

	// Non-allowlisted stranger MUST be rejected on PQ UDP handshake.
	strangerClient := NewPlayerClient(stranger, aliases, broker, nil)
	shortCtx, shortCancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer shortCancel()
	if conn, _, err := strangerClient.DialShard(shortCtx, "endor.vpqn"); err == nil {
		_ = conn.Close()
		t.Fatalf("expected non-allowlisted stranger to be rejected on PQ UDP handshake")
	}

	// Allowlisted player connects in 1-RTT PQ UDP and sends 50 rapid un-nerfed movement ticks!
	client := NewPlayerClient(playerAllowed, aliases, broker, nil)
	conn, _, err := client.DialShard(ctx, "endor.vpqn")
	if err != nil {
		t.Fatalf("DialShard endor.vpqn: %v", err)
	}
	defer conn.Close()

	for i := 1; i <= 50; i++ {
		snap, err := client.Move(ctx, conn, "char-scout-01", float64(i)*1.5, 10.0, -float64(i)*0.5)
		if err != nil {
			t.Fatalf("Move tick %d failed: %v", i, err)
		}
		if snap.PosX != float64(i)*1.5 {
			t.Fatalf("unexpected PosX on tick %d: %f", i, snap.PosX)
		}
	}
	if shard.UDP().HandshakesOK() != 1 || shard.UDP().PacketsIn() < 50 {
		t.Fatalf("unexpected UDP metrics: handshakes=%d packets=%d", shard.UDP().HandshakesOK(), shard.UDP().PacketsIn())
	}
}

func TestE2ETwoShardPortalHandoffAndAntiDuplicationReplayBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Initialize shared federation services: CRL, AliasBook, zero-port UDPBroker, and PortalLockLedger.
	issuerPub, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	crl := safety.NewRevocationList([]ed25519.PublicKey{issuerPub})
	aliases := addr.NewAliasBook()
	broker := NewUDPBroker(crl)
	ledger, err := NewMemoryPortalLockLedger(crl)
	if err != nil {
		t.Fatalf("NewMemoryPortalLockLedger: %v", err)
	}

	player, _ := addr.GenerateIdentity()
	modderA, _ := addr.GenerateIdentity()
	modderB, _ := addr.GenerateIdentity()

	// 2. Start Planet Shard A (tatooine.vpqn), Planet Shard B (naboo.vpqn), and Shard C (corellia.vpqn).
	shardA, err := StartWorldShard(ShardConfig{
		WorldAlias:     "tatooine.vpqn",
		GameID:         "swkotg-federated",
		RulesetVersion: "v1.0.0",
		AccessMode:     "allowlist",
		Allowlist:      []ed25519.PublicKey{player.SignPub},
		Mods: []ModAssetEntry{
			{ModID: "tat-terrain", Name: "Dune Sea", Version: "1.0", SwarmAssetID: "blake3:1111", LicenseID: "CC-BY-4.0", CreatorAddr: modderA.Address()},
		},
		RoyaltySplits: []RoyaltySplit{
			{RecipientID: "tatooine-host", Role: "world_host", BPS: 6000},
			{RecipientID: "tat-modder", RecipientAddr: modderA.Address(), Role: "planet_modder", BPS: 4000},
		},
		Aliases:        aliases,
		Broker:         broker,
		Ledger:         ledger,
		Revocations:    crl,
		PortalFeeMicro: 1250,
	})
	if err != nil {
		t.Fatalf("StartWorldShard tatooine: %v", err)
	}
	defer shardA.Close()

	shardB, err := StartWorldShard(ShardConfig{
		WorldAlias:     "naboo.vpqn",
		GameID:         "swkotg-federated",
		RulesetVersion: "v1.0.0",
		AccessMode:     "allowlist",
		Allowlist:      []ed25519.PublicKey{player.SignPub},
		Mods: []ModAssetEntry{
			{ModID: "naboo-theed", Name: "Theed Starport", Version: "2.1", SwarmAssetID: "blake3:2222", LicenseID: "MIT", CreatorAddr: modderB.Address()},
		},
		RoyaltySplits: []RoyaltySplit{
			{RecipientID: "naboo-host", Role: "world_host", BPS: 5000},
			{RecipientID: "naboo-modder", RecipientAddr: modderB.Address(), Role: "planet_modder", BPS: 3500, ProvenanceHash: "blake3:2222"},
			{RecipientID: "engine-core", Role: "engine_creator", BPS: 1500, ProvenanceHash: "blake3:engine"},
		},
		Aliases:        aliases,
		Broker:         broker,
		Ledger:         ledger,
		Revocations:    crl,
		PortalFeeMicro: 1250,
	})
	if err != nil {
		t.Fatalf("StartWorldShard naboo: %v", err)
	}
	defer shardB.Close()

	shardC, err := StartWorldShard(ShardConfig{
		WorldAlias:     "corellia.vpqn",
		GameID:         "swkotg-federated",
		RulesetVersion: "v1.0.0",
		AccessMode:     "allowlist",
		Allowlist:      []ed25519.PublicKey{player.SignPub},
		RoyaltySplits:  []RoyaltySplit{{RecipientID: "corellia-host", Role: "world_host", BPS: 10000}},
		Aliases:        aliases,
		Broker:         broker,
		Ledger:         ledger,
		Revocations:    crl,
	})
	if err != nil {
		t.Fatalf("StartWorldShard corellia: %v", err)
	}
	defer shardC.Close()

	// 3. Spawn player's character on Tatooine with rich Inventory + Reputation + Credits.
	origChar := CharacterState{
		CharacterID: "char-luke-007",
		PlayerPub:   player.SignPub,
		Name:        "Aric Vance",
		PosX:        100,
		PosY:        5,
		PosZ:        -40,
		Stats:       map[string]int64{"health": 1000, "stamina": 850, "piloting": 92},
		Inventory: []InventoryItem{
			{ItemID: "itm-saber-001", TemplateID: "plasma_blade_v2", Quantity: 1, ProvenanceHash: "blake3:blade-craft"},
			{ItemID: "itm-med-002", TemplateID: "bacta_pack", Quantity: 12, ProvenanceHash: "blake3:med-pack"},
		},
		Reputation:   map[string]int64{"mos_eisley_guild": 450, "naboo_royal_guard": 120},
		CreditsMicro: 500_000,
	}
	if err := shardA.SpawnPlayer(origChar); err != nil {
		t.Fatalf("SpawnPlayer on tatooine: %v", err)
	}

	// 4. Player dials tatooine.vpqn over direct 1-RTT PQ UDP, verifies manifest, walks to Starport Portal.
	pc := NewPlayerClient(player, aliases, broker, crl)
	connA, _, err := pc.DialShard(ctx, "tatooine.vpqn")
	if err != nil {
		t.Fatalf("DialShard tatooine.vpqn: %v", err)
	}
	defer connA.Close()

	manifestA, err := pc.FetchManifest(ctx, connA)
	if err != nil {
		t.Fatalf("FetchManifest tatooine: %v", err)
	}
	if manifestA.WorldAlias != "tatooine.vpqn" || len(manifestA.Mods) != 1 {
		t.Fatalf("unexpected tatooine manifest: %+v", manifestA)
	}
	if _, err := pc.Move(ctx, connA, origChar.CharacterID, 250.0, 5.0, 0.0); err != nil {
		t.Fatalf("Move to starport on tatooine: %v", err)
	}

	// 5. Player walks through Starport Portal: tatooine.vpqn -> naboo.vpqn!
	//    Shard A atomically freezes & removes character, signs PortalHandoffToken, locks nullifier on ledger.
	bundle, err := shardA.ExportCharacterForPortal(origChar.CharacterID, player, "naboo.vpqn", shardB.Identity().Address(), 5*time.Minute)
	if err != nil {
		t.Fatalf("ExportCharacterForPortal: %v", err)
	}
	// PROOF 1: Character is IMMEDIATELY gone/frozen from Tatooine (cannot dupe items on Shard A!).
	if _, stillThere := shardA.GetPlayer(origChar.CharacterID); stillThere {
		t.Fatalf("ANTI-DUPE VIOLATION: character still active on source shard after portal export")
	}
	if st, ok := ledger.State(bundle.Token.Nullifier); !ok || st != LockStateExportLocked {
		t.Fatalf("expected ledger state EXPORT_LOCKED, got %v (ok=%v)", st, ok)
	}

	// PROOF 2: Tampering with inventory quantity or credits inside the bundle MUST fail closed!
	tamperedBundle := *bundle
	tamperedTok := *bundle.Token
	tamperedTok.Character = bundle.Token.Character.Clone()
	tamperedTok.Character.Inventory[1].Quantity = 9999 // attempt to dupe bacta packs!
	tamperedBundle.Token = &tamperedTok
	if _, _, err := shardB.AdmitCharacterFromPortal(&tamperedBundle, player.SignPub); err == nil {
		t.Fatalf("ANTI-DUPE VIOLATION: tampered inventory portal token was accepted")
	}

	// PROOF 3: Presenting a naboo.vpqn portal bundle to corellia.vpqn MUST fail closed!
	if _, _, err := shardC.AdmitCharacterFromPortal(bundle, player.SignPub); err == nil {
		t.Fatalf("expected wrong-destination shard corellia.vpqn to reject naboo.vpqn token")
	}

	// PROOF 4: Concurrent race duplication attack!
	// Launch 8 goroutines racing to admit the EXACT SAME PortalBundle on naboo.vpqn over PQ UDP!
	// Strictly ONE must succeed; all 7 duplicates MUST fail closed!
	var successCount atomic.Int32
	var rejectCount atomic.Int32
	var admittedChar *CharacterState
	var admittedRoyalty *WorldRoyaltyReceipt
	var resMu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			connB, _, err := pc.DialShard(ctx, "naboo.vpqn")
			if err != nil {
				rejectCount.Add(1)
				return
			}
			defer connB.Close()
			ch, _, roy, err := pc.SubmitPortalAdmission(ctx, connB, bundle)
			if err != nil {
				rejectCount.Add(1)
				return
			}
			successCount.Add(1)
			resMu.Lock()
			admittedChar = ch
			admittedRoyalty = roy
			resMu.Unlock()
		}()
	}
	wg.Wait()

	if successCount.Load() != 1 || rejectCount.Load() != 7 {
		t.Fatalf("ANTI-DUPE RACE VIOLATION: expected exactly 1 admission and 7 blocked replays, got ok=%d rejected=%d", successCount.Load(), rejectCount.Load())
	}

	// PROOF 5: Sequential replay attack after admission MUST also fail closed with ErrPortalReplayDetected!
	if _, _, err := shardB.AdmitCharacterFromPortal(bundle, player.SignPub); err == nil || !strings.Contains(err.Error(), "replay/duplication") {
		t.Fatalf("expected sequential portal replay to fail closed with replay error, got: %v", err)
	}
	if st, ok := ledger.State(bundle.Token.Nullifier); !ok || st != LockStateImported {
		t.Fatalf("expected ledger state IMPORTED_CONSUMED, got %v (ok=%v)", st, ok)
	}

	// PROOF 6: Verify exact Character, Inventory, Reputation, and Credits arrived intact on naboo.vpqn,
	// and portal royalty splits summed to strictly 10,000 bps and exact 1250 microcredits!
	if admittedChar == nil {
		t.Fatalf("expected admitted character snapshot")
	}
	if admittedChar.Name != origChar.Name || admittedChar.CreditsMicro != origChar.CreditsMicro {
		t.Fatalf("admitted character mismatch: got %+v", admittedChar)
	}
	if !reflect.DeepEqual(admittedChar.Inventory, origChar.Inventory) || !reflect.DeepEqual(admittedChar.Reputation, origChar.Reputation) {
		t.Fatalf("admitted inventory/reputation mismatch: got inv=%+v rep=%+v", admittedChar.Inventory, admittedChar.Reputation)
	}
	if admittedRoyalty == nil {
		t.Fatalf("expected portal provenance royalty receipt on naboo.vpqn")
	}
	var bpsSum uint32
	var microSum uint64
	for _, a := range admittedRoyalty.Allocations {
		bpsSum += uint32(a.Split.BPS)
		microSum += a.Microcredits
	}
	if bpsSum != 10_000 || microSum != 1250 {
		t.Fatalf("expected 10000 bps and 1250 microcredits, got bps=%d micro=%d", bpsSum, microSum)
	}

	// PROOF 7: Player immediately moves on naboo.vpqn over live 1-RTT PQ UDP!
	connB2, _, err := pc.DialShard(ctx, "naboo.vpqn")
	if err != nil {
		t.Fatalf("DialShard naboo.vpqn post-portal: %v", err)
	}
	defer connB2.Close()
	movedB, err := pc.Move(ctx, connB2, origChar.CharacterID, 42.0, 12.0, 88.0)
	if err != nil || movedB.PosX != 42.0 {
		t.Fatalf("expected seamless gameplay on naboo.vpqn after portal handoff: moved=%+v err=%v", movedB, err)
	}

	// PROOF 8: CRL revocation immediately cuts off naboo.vpqn from UDPBroker & fails manifest verification!
	revCert, err := safety.IssueRevocationCert(
		issuerPub, issuerPriv,
		shardB.Identity().Address(), shardB.Identity().SignPub,
		"bond-naboo-01", safety.ReasonCSAMZeroTolerance, 1, time.Now(),
	)
	if err != nil {
		t.Fatalf("IssueRevocationCert: %v", err)
	}
	if err := crl.Apply(revCert); err != nil {
		t.Fatalf("crl.Apply: %v", err)
	}
	if _, _, err := pc.DialShard(ctx, "naboo.vpqn"); err == nil {
		t.Fatalf("expected CRL-revoked planet shard naboo.vpqn to be evicted and unreachable")
	}
}

func TestExpiredPortalRollbackAndSwarmWorldPackProvenance(t *testing.T) {
	ctx := context.Background()
	shardA, _ := addr.GenerateIdentity()
	shardB, _ := addr.GenerateIdentity()
	player, _ := addr.GenerateIdentity()

	// 1. Build a real content-addressed BLAKE3 game world pack via go/swarm and bind its AssetID
	//    into a signed go/world WorldProvenanceManifest.
	packData := make([]byte, 8192)
	_, _ = rand.Read(packData)
	packManifest, _, err := swarm.ChunkAndSignManifest(ctx, shardA, packData, swarm.ManifestOptions{
		HashAlg:       swarm.HashBLAKE3,
		Category:      swarm.CategoryGameWorldPack,
		Name:          "dathomir-biome-v1.pak",
		LicenseID:     "CC-BY-4.0",
		AccessMode:    "private",
		ChunkSize:     2048,
		PoUWSliceSize: 512,
		RoyaltySplits: []swarm.RoyaltySplit{
			{RecipientID: "world-artist", Role: "primary_creator", BPS: 8000},
			{RecipientID: "seeder-pool", Role: "seeder_pool", BPS: 2000},
		},
	})
	if err != nil {
		t.Fatalf("swarm.ChunkAndSignManifest: %v", err)
	}

	worldManifest, err := SignWorldManifest(shardA, ManifestConfig{
		WorldAlias:     "dathomir.vpqn",
		GameID:         "swkotg-federated",
		RulesetVersion: "v1.0.0",
		AccessMode:     "private",
		Mods: []ModAssetEntry{
			{
				ModID:        "dathomir-biome",
				Name:         packManifest.Name,
				Version:      "1.0.0",
				SwarmAssetID: packManifest.AssetID,
				LicenseID:    packManifest.LicenseID,
				CreatorAddr:  shardA.Address(),
			},
		},
		RoyaltySplits: []RoyaltySplit{
			{RecipientID: "world-host", Role: "world_host", BPS: 7000},
			{RecipientID: "world-artist", Role: "asset_artist", BPS: 3000, ProvenanceHash: packManifest.AssetID},
		},
	})
	if err != nil {
		t.Fatalf("SignWorldManifest: %v", err)
	}
	if err := worldManifest.Verify(nil); err != nil {
		t.Fatalf("worldManifest.Verify: %v", err)
	}

	// 2. Verify expired export lock rollback works ONLY after expiry and never before.
	ledger, err := NewMemoryPortalLockLedger(nil)
	if err != nil {
		t.Fatalf("NewMemoryPortalLockLedger: %v", err)
	}
	t0 := time.Now().Add(-10 * time.Minute)
	tok, err := SignPortalHandoffToken(shardA, "dathomir.vpqn", shardB.Address(), "naboo.vpqn", player, CharacterState{
		CharacterID: "char-nightsister-01",
		PlayerPub:   player.SignPub,
		Name:        "Merrin",
	}, 1, 0, t0, 5*time.Minute)
	if err != nil {
		t.Fatalf("SignPortalHandoffToken: %v", err)
	}
	if _, err := ledger.LockExport(tok, t0); err != nil {
		t.Fatalf("LockExport: %v", err)
	}
	// Rollback BEFORE expiry MUST fail closed.
	if err := ledger.RollbackExpiredExport(tok, t0.Add(2*time.Minute)); err == nil {
		t.Fatalf("expected rollback before expiry to fail closed")
	}
	// Rollback AFTER expiry succeeds and marks lock ROLLED_BACK_EXPIRED (so late import is blocked).
	if err := ledger.RollbackExpiredExport(tok, t0.Add(6*time.Minute)); err != nil {
		t.Fatalf("RollbackExpiredExport after expiry: %v", err)
	}
	if st, ok := ledger.State(tok.Nullifier); !ok || st != LockStateRolledBack {
		t.Fatalf("expected ROLLED_BACK_EXPIRED, got %v (ok=%v)", st, ok)
	}
}
