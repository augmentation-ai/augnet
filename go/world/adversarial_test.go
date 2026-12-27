package world

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"math"
	"net"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/pq"
)

func TestAdversarialPortalTamperingUnspecifiedUDPTicketAndStateHashLengthPrefix(t *testing.T) {
	shardA, _ := addr.GenerateIdentity()
	shardB, _ := addr.GenerateIdentity()
	player, _ := addr.GenerateIdentity()
	attacker, _ := addr.GenerateIdentity()
	now := time.Now().UTC()

	// 1. Unspecified IP (0.0.0.0) in ShardEndpointTicket MUST fail closed.
	badTicket := &ShardEndpointTicket{
		WorldAlias: "tatooine.vpqn",
		ShardAddr:  shardA.Address(),
		SignPub:    shardA.SignPub,
		KEMPub:     shardA.KEMPubBytes(),
		UDPAddr:    "0.0.0.0:19000",
		IssuedAt:   now.Unix(),
		ExpiresAt:  now.Add(time.Hour).Unix(),
	}
	badTicket.Signature = shardA.Sign(badTicket.canonicalPayload())
	if err := badTicket.Verify(nil, now); err == nil {
		t.Fatalf("expected unspecified IP 0.0.0.0 UDP ticket to fail closed")
	}

	// 2. Expired ShardEndpointTicket MUST fail closed.
	expTicket := &ShardEndpointTicket{
		WorldAlias: "tatooine.vpqn",
		ShardAddr:  shardA.Address(),
		SignPub:    shardA.SignPub,
		KEMPub:     shardA.KEMPubBytes(),
		UDPAddr:    "127.0.0.1:19000",
		IssuedAt:   now.Add(-2 * time.Hour).Unix(),
		ExpiresAt:  now.Add(-time.Hour).Unix(),
	}
	expTicket.Signature = shardA.Sign(expTicket.canonicalPayload())
	if err := expTicket.Verify(nil, now); err == nil {
		t.Fatalf("expected expired UDP ticket to fail closed")
	}

	// 3. Length-prefixed CanonicalStateHash MUST prevent map/inventory delimiter collisions.
	s1 := CharacterState{
		CharacterID:  "char-1",
		PlayerPub:    player.SignPub,
		Name:         "Pilot",
		Stats:        map[string]int64{"a=1": 2},
		CreditsMicro: 500,
	}
	s2 := CharacterState{
		CharacterID:  "char-1",
		PlayerPub:    player.SignPub,
		Name:         "Pilot",
		Stats:        map[string]int64{"a": 1, "": 2},
		CreditsMicro: 500,
	}
	if s1.CanonicalStateHash() == s2.CanonicalStateHash() {
		t.Fatalf("SECURITY FAILURE: CharacterState CanonicalStateHash collided across distinct stat keys")
	}

	// 4. Tampered character credits or forged player signature on PortalHandoffToken MUST fail closed!
	tok, err := SignPortalHandoffToken(shardA, "tatooine.vpqn", shardB.Address(), "naboo.vpqn", player, s1, 1, 100, now, 10*time.Minute)
	if err != nil {
		t.Fatalf("SignPortalHandoffToken: %v", err)
	}
	if err := tok.Verify(nil, now); err != nil {
		t.Fatalf("valid portal token failed Verify: %v", err)
	}

	// Inflate credits in-flight -> state_hash mismatch!
	inflated := *tok
	inflated.Character = tok.Character.Clone()
	inflated.Character.CreditsMicro = 999_999_999
	if err := inflated.Verify(nil, now); err == nil {
		t.Fatalf("expected credit-inflated portal token to fail state_hash verification")
	}

	// Attacker tries to forge player signature!
	forgedPlayer := *tok
	forgedPlayer.PlayerSignature = attacker.Sign(tok.canonicalPayload())
	if err := forgedPlayer.Verify(nil, now); err == nil {
		t.Fatalf("expected forged player signature on portal token to fail closed")
	}

	// Attacker tries to forge source shard signature!
	forgedShard := *tok
	forgedShard.SourceSignature = attacker.Sign(tok.canonicalPayload())
	if err := forgedShard.Verify(nil, now); err == nil {
		t.Fatalf("expected forged source shard signature on portal token to fail closed")
	}
}

func TestAdversarialSpoofedUDPCloseDuplicateSessionIDAndSessionCap(t *testing.T) {
	shardID, _ := addr.GenerateIdentity()
	p1, _ := addr.GenerateIdentity()
	p2, _ := addr.GenerateIdentity()
	p3, _ := addr.GenerateIdentity()

	broker := NewUDPBroker(nil)
	srv, err := StartPQUDPServer(PQUDPServerConfig{
		Identity:    shardID,
		WorldAlias:  "corellia.vpqn",
		AccessMode:  "public",
		Broker:      broker,
		MaxSessions: 2, // bounded cap tested directly!
		Handler: func(sess *PQUDPServerSession, payload []byte) {
			_ = sess.Send(append([]byte("echo:"), payload...))
		},
	})
	if err != nil {
		t.Fatalf("StartPQUDPServer: %v", err)
	}
	defer srv.Close()

	ticket, err := broker.Resolve("corellia.vpqn", nil, time.Now())
	if err != nil {
		t.Fatalf("broker.Resolve: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Session 1 connects cleanly.
	c1, err := DialPQUDP(ctx, p1, ticket, nil)
	if err != nil {
		t.Fatalf("DialPQUDP c1: %v", err)
	}
	defer c1.Close()

	// 1. Spoofed 13-byte unauthenticated udpMsgClose MUST NOT disconnect c1!
	rawUDP, err := net.Dial("udp", ticket.UDPAddr)
	if err != nil {
		t.Fatalf("raw udp dial: %v", err)
	}
	defer rawUDP.Close()
	var spoofClose [13]byte
	copy(spoofClose[0:4], pqUDPMagic[:])
	spoofClose[4] = udpMsgClose
	binary.BigEndian.PutUint64(spoofClose[5:13], c1.SessionID)
	_, _ = rawUDP.Write(spoofClose[:])
	time.Sleep(40 * time.Millisecond)

	if err := c1.Send([]byte("alive-after-spoof")); err != nil {
		t.Fatalf("c1 Send after spoofed close: %v", err)
	}
	echo1, err := c1.Recv(ctx)
	if err != nil || string(echo1) != "echo:alive-after-spoof" {
		t.Fatalf("SECURITY FAILURE: spoofed unauthenticated udpMsgClose tore down c1! got=%q err=%v", echo1, err)
	}

	// 2. Colliding ClientHello reusing c1.SessionID MUST be refused without overwriting c1!
	var cNonce [16]byte
	_, _ = rand.Read(cNonce[:])
	kemCT, _, err := pq.HybridEncapsulate(ticket.KEMPub, []byte("vpqn-pqudp-v1:"+ticket.ShardAddr))
	if err != nil {
		t.Fatalf("HybridEncapsulate: %v", err)
	}
	sigMsg := pqUDPClientHelloSigPayload(ticket.ShardAddr, c1.SessionID, cNonce[:], kemCT, p2.SignPub)
	p2Sig := p2.Sign(sigMsg)
	hello := make([]byte, 0, clientHelloLen)
	hello = append(hello, pqUDPMagic[:]...)
	hello = append(hello, udpMsgClientHello)
	var sidB [8]byte
	binary.BigEndian.PutUint64(sidB[:], c1.SessionID)
	hello = append(hello, sidB[:]...)
	hello = append(hello, cNonce[:]...)
	hello = append(hello, kemCT...)
	hello = append(hello, p2.SignPub...)
	hello = append(hello, p2Sig...)
	_, _ = rawUDP.Write(hello)
	time.Sleep(40 * time.Millisecond)

	// c1 MUST still work uninterrupted with its original keys!
	if err := c1.Send([]byte("still-c1")); err != nil {
		t.Fatalf("c1 Send after duplicate SID ClientHello: %v", err)
	}
	echo2, err := c1.Recv(ctx)
	if err != nil || string(echo2) != "echo:still-c1" {
		t.Fatalf("SECURITY FAILURE: duplicate SessionID ClientHello overwrote c1! got=%q err=%v", echo2, err)
	}

	// 3. Session cap enforcement (MaxSessions = 2): c2 succeeds, c3 fails closed!
	c2, err := DialPQUDP(ctx, p2, ticket, nil)
	if err != nil {
		t.Fatalf("DialPQUDP c2: %v", err)
	}
	defer c2.Close()

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer shortCancel()
	if c3, err := DialPQUDP(shortCtx, p3, ticket, nil); err == nil {
		c3.Close()
		t.Fatalf("SECURITY FAILURE: 3rd session exceeded MaxSessions=2 cap")
	}

	// 4. Legitimate AEAD-authenticated c1.Close() removes c1 cleanly so c3 can now connect!
	_ = c1.Close()
	time.Sleep(40 * time.Millisecond)
	c3OK, err := DialPQUDP(ctx, p3, ticket, nil)
	if err != nil {
		t.Fatalf("expected c3 to connect after legitimate AEAD-authenticated c1.Close(): %v", err)
	}
	_ = c3OK.Close()
}

func TestAdversarialPortalCallerPubDuplicateCharAndCoordsCommitment(t *testing.T) {
	shardA, _ := addr.GenerateIdentity()
	shardB, _ := addr.GenerateIdentity()
	player, _ := addr.GenerateIdentity()
	ledger, err := NewMemoryPortalLockLedger(nil)
	if err != nil {
		t.Fatalf("NewMemoryPortalLockLedger: %v", err)
	}
	aliases := addr.NewAliasBook()
	broker := NewUDPBroker(nil)

	wA, err := StartWorldShard(ShardConfig{
		Identity:       shardA,
		WorldAlias:     "endor.vpqn",
		GameID:         "quantnet-rpg",
		RulesetVersion: "1.0",
		AccessMode:     "public",
		Aliases:        aliases,
		Broker:         broker,
		Ledger:         ledger,
		RoyaltySplits:  []RoyaltySplit{{RecipientID: shardA.Address(), Role: "primary_creator", BPS: 10000}},
	})
	if err != nil {
		t.Fatalf("StartWorldShard A: %v", err)
	}
	defer wA.Close()

	wB, err := StartWorldShard(ShardConfig{
		Identity:       shardB,
		WorldAlias:     "hoth.vpqn",
		GameID:         "quantnet-rpg",
		RulesetVersion: "1.0",
		AccessMode:     "public",
		Aliases:        aliases,
		Broker:         broker,
		Ledger:         ledger,
		RoyaltySplits:  []RoyaltySplit{{RecipientID: shardB.Address(), Role: "primary_creator", BPS: 10000}},
	})
	if err != nil {
		t.Fatalf("StartWorldShard B: %v", err)
	}
	defer wB.Close()

	// 1. CanonicalStateHash MUST commit PosX/PosY/PosZ AND normalize -0.0 == +0.0!
	negZero := math.Copysign(0, -1)
	cPosZero := CharacterState{CharacterID: "c1", PlayerPub: player.SignPub, Name: "Luke", PosX: 0.0, PosY: 1.5, PosZ: -2.5}
	cNegZero := CharacterState{CharacterID: "c1", PlayerPub: player.SignPub, Name: "Luke", PosX: negZero, PosY: 1.5, PosZ: -2.5}
	cMoved := CharacterState{CharacterID: "c1", PlayerPub: player.SignPub, Name: "Luke", PosX: 99.0, PosY: 1.5, PosZ: -2.5}
	if cPosZero.CanonicalStateHash() != cNegZero.CanonicalStateHash() {
		t.Fatalf("expected -0.0 to normalize identically to +0.0 in CanonicalStateHash")
	}
	if cPosZero.CanonicalStateHash() == cMoved.CanonicalStateHash() {
		t.Fatalf("SECURITY FAILURE: PosX change did not alter CanonicalStateHash")
	}

	// 2. NaN/Inf coordinates MUST fail closed in SignPortalHandoffToken and PlayerClient.Move!
	badChar := cPosZero
	badChar.PosX = math.NaN()
	if _, err := SignPortalHandoffToken(shardA, "endor.vpqn", shardB.Address(), "hoth.vpqn", player, badChar, 1, 0, time.Now(), time.Minute); err == nil {
		t.Fatalf("expected NaN PosX to fail SignPortalHandoffToken")
	}
	badChar.PosX = math.Inf(1)
	if _, err := SignPortalHandoffToken(shardA, "endor.vpqn", shardB.Address(), "hoth.vpqn", player, badChar, 1, 0, time.Now(), time.Minute); err == nil {
		t.Fatalf("expected +Inf PosX to fail SignPortalHandoffToken")
	}

	cli := NewPlayerClient(player, aliases, broker, nil)
	connA, _, err := cli.DialShard(context.Background(), "endor.vpqn")
	if err != nil {
		t.Fatalf("DialShard endor: %v", err)
	}
	defer connA.Close()
	if _, err := cli.Move(context.Background(), connA, "c1", math.NaN(), 0, 0); err == nil {
		t.Fatalf("expected NaN coordinate in Move to fail closed")
	}

	// 3. AdmitCharacterFromPortal MUST refuse empty callerPub (no bypass!) AND duplicate active CharacterID!
	wA.SpawnPlayer(cPosZero)
	bundle, err := wA.ExportCharacterForPortal("c1", player, "hoth.vpqn", shardB.Address(), 5*time.Minute)
	if err != nil {
		t.Fatalf("ExportCharacterToPortal: %v", err)
	}
	// Empty callerPub MUST fail closed!
	if _, _, err := wB.AdmitCharacterFromPortal(bundle, nil); err == nil {
		t.Fatalf("SECURITY FAILURE: AdmitCharacterFromPortal accepted nil/empty callerPub")
	}
	// Duplicate active CharacterID on wB MUST fail closed BEFORE consuming the ledger lock!
	wB.SpawnPlayer(cPosZero)
	if _, _, err := wB.AdmitCharacterFromPortal(bundle, player.SignPub); err == nil {
		t.Fatalf("SECURITY FAILURE: AdmitCharacterFromPortal overwrote already-active character on destination shard")
	}
	// Verify ledger lock is still EXPORT_LOCKED (not prematurely consumed by the refused duplicate admission!).
	ledger.mu.Lock()
	entry := ledger.byNullifier[bundle.Token.Nullifier]
	ledger.mu.Unlock()
	if entry == nil || entry.state != LockStateExportLocked {
		t.Fatalf("expected ledger lock to stay EXPORT_LOCKED after refused duplicate admission, got %+v", entry)
	}
}
