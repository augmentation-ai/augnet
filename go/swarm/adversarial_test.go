package swarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
)

func TestAdversarialPeerRecordPinUnspecifiedIPClassicalTLSAndCanonicalLengthPrefix(t *testing.T) {
	id, err := addr.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	validFP := strings.Repeat("ab", 32) // 64 hex chars

	// 1. Short / non-64-hex CertFingerprint MUST fail closed.
	badPin := &PeerRecord{
		PeerAddr:        id.Address(),
		SignPub:         id.SignPub,
		KEMPub:          id.KEMPubBytes(),
		Endpoint:        "127.0.0.1:9000",
		CertFingerprint: "deadbeef",
		Assets:          []string{"asset-1"},
		IssuedAt:        time.Now().Unix(),
	}
	badPin.Signature = id.Sign(badPin.canonicalPayload())
	if err := badPin.Verify(nil); err == nil {
		t.Fatalf("expected non-64-hex cert_fingerprint to fail closed")
	}

	// 2. Unspecified IP (0.0.0.0) endpoint MUST fail closed.
	unspec := &PeerRecord{
		PeerAddr:        id.Address(),
		SignPub:         id.SignPub,
		KEMPub:          id.KEMPubBytes(),
		Endpoint:        "0.0.0.0:9000",
		CertFingerprint: validFP,
		Assets:          []string{"asset-1"},
		IssuedAt:        time.Now().Unix(),
	}
	unspec.Signature = id.Sign(unspec.canonicalPayload())
	if err := unspec.Verify(nil); err == nil {
		t.Fatalf("expected unspecified IP 0.0.0.0 endpoint to fail closed")
	}

	// 3. Length-prefixed canonicalPayload MUST prevent boundary collisions across variable-length fields.
	r1 := &PeerRecord{
		PeerAddr:        id.Address(),
		SignPub:         id.SignPub,
		KEMPub:          id.KEMPubBytes(),
		Endpoint:        "127.0.0.1:9000",
		CertFingerprint: validFP,
		Assets:          []string{"a,b"},
		IssuedAt:        1700000000,
	}
	r2 := *r1
	r2.Assets = []string{"a", "b"}
	if bytes.Equal(r1.canonicalPayload(), r2.canonicalPayload()) {
		t.Fatalf("SECURITY FAILURE: PeerRecord canonical payload collided on [\"a,b\"] vs [\"a\",\"b\"]")
	}

	// 4. Classical-only TLS client MUST be refused by PQRequire SwarmPeer.
	peer, err := StartSwarmPeer(PeerConfig{Identity: id})
	if err != nil {
		t.Fatalf("StartSwarmPeer: %v", err)
	}
	defer peer.Close()

	classicalConn, err := tls.Dial("tcp", peer.Endpoint(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
		InsecureSkipVerify: true,
	})
	if err == nil {
		classicalConn.Close()
		t.Fatalf("expected classical-only TLS client to be rejected by SwarmPeer")
	}

	// 5. Bounded RPC dial timeout against a stalled TCP server MUST terminate cleanly without hanging.
	stallLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("stall listen: %v", err)
	}
	defer stallLn.Close()
	go func() {
		c, err := stallLn.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(3 * time.Second)
		}
	}()

	stallRec := &PeerRecord{
		PeerAddr:        id.Address(),
		SignPub:         id.SignPub,
		KEMPub:          id.KEMPubBytes(),
		Endpoint:        stallLn.Addr().String(),
		CertFingerprint: validFP,
		Assets:          []string{"asset-1"},
		IssuedAt:        time.Now().Unix(),
	}
	stallRec.Signature = id.Sign(stallRec.canonicalPayload())

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := dialPeerRPC(ctx, stallRec, nil, swarmRPCReq{Op: "get_manifest", AssetID: "asset-1"}); err == nil {
		t.Fatalf("expected stalled peer RPC to time out")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("dialPeerRPC did not respect bounded timeout: took %v", elapsed)
	}
}

func TestAdversarialPoUWSlice0StampedAsSlice1AndOddLeafDuplicationFailsClosed(t *testing.T) {
	pubID, _ := addr.GenerateIdentity()
	seederID, _ := addr.GenerateIdentity()

	// Build a 1-chunk asset containing 5 distinct 1 KiB PoUW slices (odd count -> tests trailing self-duplication too!).
	sliceSize := 1024
	data := make([]byte, 5*sliceSize)
	for i := range 5 {
		for j := range sliceSize {
			data[i*sliceSize+j] = byte((i+1)*37 + j)
		}
	}
	manifest, chunks, err := ChunkAndSignManifest(context.Background(), pubID, data, ManifestOptions{
		Name:          "PoUW Index Binding Test",
		Category:      CategoryOpenDataset,
		LicenseID:     "CC-BY-4.0",
		AccessMode:    "private",
		HashAlg:       HashBLAKE3,
		ChunkSize:     len(data),
		PoUWSliceSize: sliceSize,
		RoyaltySplits: []RoyaltySplit{
			{RecipientID: pubID.Address(), Role: "primary_creator", BPS: 10000},
		},
	})
	if err != nil {
		t.Fatalf("ChunkAndSignManifest: %v", err)
	}

	// Build honest Slice 0 proof first.
	sliceLeaves := buildSliceLeaves(manifest.HashAlg, chunks[0], sliceSize)
	proofSlice0, err := BuildMerkleProof(manifest.HashAlg, sliceLeaves, 0)
	if err != nil {
		t.Fatalf("BuildMerkleProof(0): %v", err)
	}
	// Verify honest Slice 0 passes bound verification.
	if !VerifyMerkleProofBound(manifest.HashAlg, manifest.Chunks[0].PoUWRoot, sliceLeaves[0], proofSlice0, 0, len(sliceLeaves)) {
		t.Fatalf("expected honest slice 0 proof to pass VerifyMerkleProofBound")
	}

	// Attack 1 [P0-1]: Dishonest seeder holds ONLY Slice 0, answers challenge for SliceIndex=1
	// by stamping LeafIndex=1 onto Slice 0's Merkle steps! MUST FAIL CLOSED!
	ch1, err := NewStorageChallenge(manifest, pubID.Address(), 0, 1, time.Now(), 5*time.Minute)
	if err != nil {
		t.Fatalf("NewStorageChallenge(1): %v", err)
	}
	forgedSteps := append([]MerkleProofStep(nil), proofSlice0.Steps...)
	forgedSliceProof := &MerkleProof{LeafIndex: 1, Steps: forgedSteps}
	chunkProof, _ := BuildMerkleProof(manifest.HashAlg, manifest.ChunkLeaves(), 0)
	slice0Bytes := chunks[0][:sliceSize]
	transcript := computePoUWTranscript(manifest.HashAlg, ch1.ChallengeID, manifest.AssetID, 0, 1, slice0Bytes, seederID.Address())
	forgedProof := &StorageProof{
		ChallengeID:    ch1.ChallengeID,
		AssetID:        manifest.AssetID,
		ChunkIndex:     0,
		SliceIndex:     1,
		SliceBytes:     slice0Bytes,
		SliceProof:     forgedSliceProof,
		ChunkProof:     chunkProof,
		SeederAddr:     seederID.Address(),
		SeederSignPub:  seederID.SignPub,
		SeederKEMPub:   seederID.KEMPubBytes(),
		TranscriptHash: transcript,
		RespondedAt:    time.Now().UTC().Unix(),
	}
	forgedProof.Signature = seederID.Sign(forgedProof.canonicalPayload())

	if err := VerifyStorageProof(manifest, ch1, forgedProof, nil, time.Now()); err == nil {
		t.Fatalf("SECURITY FAILURE: dishonest seeder passed SliceIndex=1 challenge using Slice 0 proof!")
	}
	if VerifyMerkleProofBound(manifest.HashAlg, manifest.Chunks[0].PoUWRoot, sliceLeaves[0], forgedSliceProof, 1, len(sliceLeaves)) {
		t.Fatalf("SECURITY FAILURE: VerifyMerkleProofBound accepted Slice 0 steps stamped with LeafIndex=1!")
	}

	// Attack 2: Wrong totalLeaves depth MUST fail closed.
	if VerifyMerkleProofBound(manifest.HashAlg, manifest.Chunks[0].PoUWRoot, sliceLeaves[0], proofSlice0, 0, 16) {
		t.Fatalf("SECURITY FAILURE: VerifyMerkleProofBound accepted wrong tree height (totalLeaves=16 vs 5)")
	}

	// Attack 3: Trailing odd leaf (index 4 of 5) with non-self sibling MUST fail closed.
	proofLast, err := BuildMerkleProof(manifest.HashAlg, sliceLeaves, 4)
	if err != nil {
		t.Fatalf("BuildMerkleProof(4): %v", err)
	}
	if !VerifyMerkleProofBound(manifest.HashAlg, manifest.Chunks[0].PoUWRoot, sliceLeaves[4], proofLast, 4, len(sliceLeaves)) {
		t.Fatalf("expected honest trailing odd leaf 4 proof to pass")
	}
	badOdd := &MerkleProof{LeafIndex: 4, Steps: append([]MerkleProofStep(nil), proofLast.Steps...)}
	badOdd.Steps[0].Sibling[0] ^= 0xff
	if VerifyMerkleProofBound(manifest.HashAlg, manifest.Chunks[0].PoUWRoot, sliceLeaves[4], badOdd, 4, len(sliceLeaves)) {
		t.Fatalf("SECURITY FAILURE: trailing odd leaf proof accepted mutated self-duplicate sibling")
	}
}

func TestAdversarialManifestTamperedSliceCountRejected(t *testing.T) {
	pubID, err := addr.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	// 5120 bytes with 1024B PoUW slices => exact SliceCount == 5.
	payload := make([]byte, 5120)
	for i := range payload {
		payload[i] = byte((i*17 + 3) & 0xff)
	}
	manifest, _, err := ChunkAndSignManifest(context.Background(), pubID, payload, ManifestOptions{
		Name:          "slice-count-consistency-asset",
		Category:      CategoryOpenDataset,
		LicenseID:     "MIT",
		AccessMode:    "private",
		HashAlg:       HashBLAKE3,
		ChunkSize:     16384,
		PoUWSliceSize: 1024,
		RoyaltySplits: []RoyaltySplit{
			{RecipientID: "creator", Role: "primary_creator", BPS: 10_000},
		},
	})
	if err != nil {
		t.Fatalf("ChunkAndSignManifest: %v", err)
	}
	if err := manifest.Verify(nil); err != nil {
		t.Fatalf("expected honest manifest to pass Verify: %v", err)
	}

	// Re-sign manifest with tampered SliceCount (inflated 6 and shrunk 0/4) -- Verify MUST fail closed!
	for _, badCount := range []int{0, 4, 6} {
		tampered := *manifest
		tampered.Chunks = append([]ChunkDescriptor(nil), manifest.Chunks...)
		tampered.Chunks[0].SliceCount = badCount
		tampered.Signature = ed25519.Sign(pubID.SignPriv, tampered.canonicalPayload())
		if err := tampered.Verify(nil); err == nil {
			t.Fatalf("SECURITY FAILURE: AssetManifest.Verify accepted tampered SliceCount=%d (expected 5)", badCount)
		}
	}
}
