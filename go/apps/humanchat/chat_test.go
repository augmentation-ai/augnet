package humanchat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
)

func TestDirectRatchetForwardSecrecyPQStepAndVPQNDropPointer(t *testing.T) {
	alice, _ := addr.GenerateIdentity()
	bob, _ := addr.GenerateIdentity()

	// Alice initiates a PQ-ratcheted E2EE session with Bob using Bob's Hybrid X25519+ML-KEM-768 key.
	aliceSess, initMsg, err := InitiateDirectSession(alice, bob.Address(), bob.SignPub, bob.KEMPubBytes())
	if err != nil {
		t.Fatalf("InitiateDirectSession: %v", err)
	}
	bobSess, err := AcceptDirectSession(bob, initMsg)
	if err != nil {
		t.Fatalf("AcceptDirectSession: %v", err)
	}

	// Send 3 messages -> every message advances the symmetric ratchet chain key!
	dropBytes := []byte("encrypted-video-or-doc-payload")
	dropHash := sha256.Sum256(dropBytes)
	dropPtr := &VPQNDropPointer{
		DropID:          "drop_01",
		OriginVPQN:      alice.Address(),
		ContentSHA256:   dropHash[:],
		FileKeyWrapped:  bytes.Repeat([]byte{0xab}, 32),
		SizeBytes:       uint64(len(dropBytes)),
		MimeType:        "application/octet-stream",
		ExpiresAtUnix:   time.Now().Add(time.Hour).Unix(),
	}

	m1, err := aliceSess.EncryptMessage("hello bob over PQ ratchet", nil)
	if err != nil {
		t.Fatalf("EncryptMessage 1: %v", err)
	}
	keyAfter1 := aliceSess.CurrentChainKeyForTest()

	m2, err := aliceSess.EncryptMessage("attached via VPQN Drop", dropPtr)
	if err != nil {
		t.Fatalf("EncryptMessage 2: %v", err)
	}
	keyAfter2 := aliceSess.CurrentChainKeyForTest()
	if bytes.Equal(keyAfter1, keyAfter2) {
		t.Fatalf("ratchet chain key did not advance between messages")
	}

	// Perform a Hybrid X25519+ML-KEM-768 PQ ratchet step (Post-Compromise Security)!
	pqStep, err := aliceSess.StepPQRatchet(bob.KEMPubBytes())
	if err != nil {
		t.Fatalf("StepPQRatchet: %v", err)
	}
	m3, err := aliceSess.EncryptMessage("post-PQ-ratchet secret", nil)
	if err != nil {
		t.Fatalf("EncryptMessage 3: %v", err)
	}

	// Bob decrypts m1, m2 (including Drop pointer), applies PQ ratchet step, and decrypts m3.
	p1, err := bobSess.DecryptMessage(m1)
	if err != nil || p1.Text != "hello bob over PQ ratchet" {
		t.Fatalf("DecryptMessage 1: %+v err=%v", p1, err)
	}
	p2, err := bobSess.DecryptMessage(m2)
	if err != nil || p2.Text != "attached via VPQN Drop" || p2.Drop == nil || p2.Drop.DropID != "drop_01" {
		t.Fatalf("DecryptMessage 2: %+v err=%v", p2, err)
	}
	if err := bobSess.ApplyPQRatchet(pqStep); err != nil {
		t.Fatalf("ApplyPQRatchet: %v", err)
	}
	p3, err := bobSess.DecryptMessage(m3)
	if err != nil || p3.Text != "post-PQ-ratchet secret" {
		t.Fatalf("DecryptMessage 3: %+v err=%v", p3, err)
	}

	// Replay of m1 MUST fail (forward secrecy: old message key already deleted/advanced).
	if _, err := bobSess.DecryptMessage(m1); err == nil {
		t.Fatalf("expected replayed message m1 to fail decryption after ratchet advance")
	}
}

func TestGroupE2EEAndMemberRemovalRekeyOver3HopVPQN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Spin up 3-hop PQ onion relays.
	e, _ := onion.StartRelay(onion.RelayConfig{Name: "e", Role: onion.RoleEntry})
	defer e.Close()
	m, _ := onion.StartRelay(onion.RelayConfig{Name: "m", Role: onion.RoleMiddle})
	defer m.Close()
	rv, _ := onion.StartRelay(onion.RelayConfig{Name: "rv", Role: onion.RoleRendezvous})
	defer rv.Close()
	path := []onion.HopSpec{e.Spec(), m.Spec(), rv.Spec()}

	alice, _ := addr.GenerateIdentity()
	bob, _ := addr.GenerateIdentity()
	charlie, _ := addr.GenerateIdentity()

	// Create E2EE group with Alice (admin), Bob, and Charlie.
	grp, invites, err := CreateGroup(alice, "quantum-founders", []GroupMember{
		{Address: bob.Address(), SignPub: bob.SignPub, KEMPub: bob.KEMPubBytes()},
		{Address: charlie.Address(), SignPub: charlie.SignPub, KEMPub: charlie.KEMPubBytes()},
	})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bobGrp, err := JoinGroup(bob, invites[bob.Address()])
	if err != nil {
		t.Fatalf("Bob JoinGroup: %v", err)
	}
	charlieGrp, err := JoinGroup(charlie, invites[charlie.Address()])
	if err != nil {
		t.Fatalf("Charlie JoinGroup: %v", err)
	}

	// Expose Bob's zero-port human_chat inbox over 3-hop *.vpqn!
	inbox, err := ExposeChatInbox(ctx, bob, path, []GroupMember{
		{Address: alice.Address(), SignPub: alice.SignPub, KEMPub: alice.KEMPubBytes()},
	})
	if err != nil {
		t.Fatalf("ExposeChatInbox: %v", err)
	}
	defer inbox.Close()
	if inbox.ListeningPorts() != 0 {
		t.Fatalf("expected 0 listening public ports, got %d", inbox.ListeningPorts())
	}

	// Alice encrypts an Epoch-1 group message and delivers it to Bob over the 3-hop *.vpqn circuit!
	msg1, err := grp.EncryptGroupMessage("epoch 1: welcome bob and charlie", nil)
	if err != nil {
		t.Fatalf("EncryptGroupMessage 1: %v", err)
	}
	if err := SendGroupMessageOverVPQN(ctx, alice, path, bob.Address(), msg1); err != nil {
		t.Fatalf("SendGroupMessageOverVPQN: %v", err)
	}

	received := inbox.DrainMessages()
	if len(received) != 1 {
		t.Fatalf("expected 1 message in Bob's inbox, got %d", len(received))
	}
	decBob, err := bobGrp.DecryptGroupMessage(received[0])
	if err != nil || decBob.Text != "epoch 1: welcome bob and charlie" {
		t.Fatalf("Bob decrypt epoch 1: %+v err=%v", decBob, err)
	}
	decCharlie, err := charlieGrp.DecryptGroupMessage(msg1)
	if err != nil || decCharlie.Text != "epoch 1: welcome bob and charlie" {
		t.Fatalf("Charlie decrypt epoch 1: %+v err=%v", decCharlie, err)
	}

	// Remove Charlie -> epoch advances & rekeys via Hybrid PQ KEM ONLY to remaining members (Bob)!
	rekeys, err := grp.RemoveMemberAndRekey(charlie.Address())
	if err != nil {
		t.Fatalf("RemoveMemberAndRekey: %v", err)
	}
	if _, hasCharlie := rekeys[charlie.Address()]; hasCharlie {
		t.Fatalf("removed member must NOT receive new epoch rekey")
	}
	if err := bobGrp.ApplyRekey(bob, rekeys[bob.Address()]); err != nil {
		t.Fatalf("Bob ApplyRekey: %v", err)
	}

	msg2, err := grp.EncryptGroupMessage("epoch 2: confidential without charlie", nil)
	if err != nil {
		t.Fatalf("EncryptGroupMessage 2: %v", err)
	}
	decBob2, err := bobGrp.DecryptGroupMessage(msg2)
	if err != nil || decBob2.Text != "epoch 2: confidential without charlie" {
		t.Fatalf("Bob decrypt epoch 2: %+v err=%v", decBob2, err)
	}
	// Charlie MUST NOT be able to decrypt post-removal Epoch 2 message!
	if _, err := charlieGrp.DecryptGroupMessage(msg2); err == nil {
		t.Fatalf("SECURITY FAILURE: removed member Charlie decrypted post-removal group message")
	}
}
