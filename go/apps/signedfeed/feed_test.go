package signedfeed

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
)

func TestSignedFeedPublishPullVerifyAndTamperDetection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	issuerPub, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	crl := safety.NewRevocationList([]ed25519.PublicKey{issuerPub})

	e, _ := onion.StartRelay(onion.RelayConfig{Name: "e", Role: onion.RoleEntry, Revocations: crl})
	defer e.Close()
	m, _ := onion.StartRelay(onion.RelayConfig{Name: "m", Role: onion.RoleMiddle, Revocations: crl})
	defer m.Close()
	rv, _ := onion.StartRelay(onion.RelayConfig{
		Name:                     "rv",
		Role:                     onion.RoleRendezvous,
		Revocations:              crl,
		RequirePublicAttestation: true,
		TrustedIssuers:           map[string]ed25519.PublicKey{safety.KeyID(issuerPub): issuerPub},
		MinPublicBond:            1_000,
	})
	defer rv.Close()
	path := []onion.HopSpec{e.Spec(), m.Spec(), rv.Spec()}

	creator, _ := addr.GenerateIdentity()
	follower, _ := addr.GenerateIdentity()

	feed := NewCreatorFeed(creator)
	if _, err := feed.PublishPost("Post 1", "Launching my self-hosted .vpqn creator feed.", []string{"quantnet", "launch"}, time.Now()); err != nil {
		t.Fatalf("PublishPost 1: %v", err)
	}
	if _, err := feed.PublishPost("Post 2", "Zero open ports, post-quantum 3-hop routing.", []string{"pq"}, time.Now().Add(time.Minute)); err != nil {
		t.Fatalf("PublishPost 2: %v", err)
	}
	if _, err := feed.PublishPost("Post 3", "Every post is hash-chained and Ed25519-signed.", []string{"crypto"}, time.Now().Add(2*time.Minute)); err != nil {
		t.Fatalf("PublishPost 3: %v", err)
	}

	att, err := safety.IssuePublisherAttestation(issuerPub, issuerPriv, creator.Address(), creator.SignPub, "bond-feed-01", 5_000, safety.ProfileTypedAPI, time.Now(), time.Hour)
	if err != nil {
		t.Fatalf("attestation: %v", err)
	}
	pub, err := feed.ExposeOverVPQN(ctx, path, att)
	if err != nil {
		t.Fatalf("ExposeOverVPQN: %v", err)
	}
	defer pub.Close()
	if pub.ListeningPorts() != 0 {
		t.Fatalf("expected 0 listening ports, got %d", pub.ListeningPorts())
	}

	// Follower pulls and verifies all 3 hash-chained posts over 3-hop *.vpqn!
	pulled, err := PullAndVerifyFeed(ctx, follower, path, creator.Address(), crl)
	if err != nil {
		t.Fatalf("PullAndVerifyFeed: %v", err)
	}
	if !pulled.Untrusted || len(pulled.Posts) != 3 {
		t.Fatalf("expected 3 untrusted-tagged verified posts, got %+v", pulled)
	}
	if pulled.Posts[0].Seq != 1 || pulled.Posts[2].Seq != 3 || pulled.Posts[2].Title != "Post 3" {
		t.Fatalf("unexpected post sequence: %+v", pulled.Posts)
	}

	// Adversarial tamper tests on VerifyFeedChain:
	// 1. Edited post body MUST fail signature & hash check.
	edited := append([]SignedPost(nil), pulled.Posts...)
	edited[1].Body = "TAMPERED POST BODY"
	if err := VerifyFeedChain(creator.Address(), edited); err == nil {
		t.Fatalf("expected edited post body to fail VerifyFeedChain")
	}

	// 2. Deleted middle post MUST break hash chain & seq continuity!
	deleted := []SignedPost{pulled.Posts[0], pulled.Posts[2]}
	if err := VerifyFeedChain(creator.Address(), deleted); err == nil {
		t.Fatalf("expected deleted post to break hash chain")
	}

	// 3. Reordered posts MUST fail chain check!
	reordered := []SignedPost{pulled.Posts[1], pulled.Posts[0], pulled.Posts[2]}
	if err := VerifyFeedChain(creator.Address(), reordered); err == nil {
		t.Fatalf("expected reordered posts to fail VerifyFeedChain")
	}

	// 4. Forged author key claiming creator's address MUST fail self-certifying binding!
	impostor, _ := addr.GenerateIdentity()
	impFeed := NewCreatorFeed(impostor)
	p, _ := impFeed.PublishPost("Fake", "Impersonation", nil, time.Now())
	if err := VerifyFeedChain(creator.Address(), []SignedPost{*p}); err == nil {
		t.Fatalf("expected impostor post to fail self-certifying address verification")
	}
}
