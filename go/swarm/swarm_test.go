package swarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/pq"
	"github.com/augmentation-ai/augnet/safety"
)

func TestBLAKE3OfficialVectorsAndMerkleProof(t *testing.T) {
	// Official BLAKE3-256 spec test vectors (input bytes[i] = byte(i % 251)):
	makePattern := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i % 251)
		}
		return b
	}
	vectors := []struct {
		name string
		in   []byte
		want string
	}{
		{
			name: "empty",
			in:   nil,
			want: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
		},
		{
			name: "len-1",
			in:   makePattern(1),
			want: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
		},
		{
			name: "len-64",
			in:   makePattern(64),
			want: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
		},
		{
			name: "len-1024",
			in:   makePattern(1024),
			want: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
		},
		{
			name: "len-1025",
			in:   makePattern(1025),
			want: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
		},
		{
			name: "len-2048",
			in:   makePattern(2048),
			want: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
		},
		{
			name: "len-3073",
			in:   makePattern(3073),
			want: "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
		},
		{
			name: "len-65536",
			in:   makePattern(65536),
			want: "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe",
		},
	}

	for _, tc := range vectors {
		got := SumBLAKE3(tc.in)
		gotHex := hex.EncodeToString(got[:])
		if gotHex != tc.want {
			t.Fatalf("BLAKE3(%s) = %s, want %s", tc.name, gotHex, tc.want)
		}
	}

	// Verify Merkle roundtrip & tamper rejection for both BLAKE3 and SHA-256.
	for _, alg := range []HashAlgorithm{HashBLAKE3, HashSHA256} {
		leaves := make([][32]byte, 7)
		for i := range leaves {
			leaves[i] = HashLeaf(alg, []byte{byte(i), byte(i * 3), 0xaa})
		}
		root := ComputeMerkleRoot(alg, leaves)
		for i, leaf := range leaves {
			proof, err := BuildMerkleProof(alg, leaves, i)
			if err != nil {
				t.Fatalf("BuildMerkleProof(%s, %d): %v", alg, i, err)
			}
			if !VerifyMerkleProof(alg, root, leaf, proof) {
				t.Fatalf("VerifyMerkleProof(%s, %d) failed for valid leaf", alg, i)
			}
			forged := HashLeaf(alg, []byte("forged-leaf"))
			if VerifyMerkleProof(alg, root, forged, proof) {
				t.Fatalf("VerifyMerkleProof(%s, %d) accepted forged leaf", alg, i)
			}
		}
	}
}

func TestRoyaltySplitsExact10000BPSAndLawfulManifestGuards(t *testing.T) {
	ctx := context.Background()
	pub, err := addr.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}

	// Matches vpqn-ledger/src/receipts.rs exact allocation test vector (1001 microcredits -> 701 + 250 + 50).
	splits := []RoyaltySplit{
		{RecipientID: "creator", Role: "primary_creator", BPS: 7000, ProvenanceHash: "blake3:orig-weights"},
		{RecipientID: "dataset-upstream", Role: "upstream_provenance", BPS: 2500, ProvenanceHash: "blake3:dataset"},
		{RecipientID: "seeder-pool", Role: "seeder_pool", BPS: 500},
	}
	allocs, err := AllocateRoyaltySplits(1001, splits)
	if err != nil {
		t.Fatalf("AllocateRoyaltySplits: %v", err)
	}
	if allocs[0].Microcredits != 701 || allocs[1].Microcredits != 250 || allocs[2].Microcredits != 50 {
		t.Fatalf("unexpected allocations: %+v", allocs)
	}

	// Bad bps sum (9999) MUST fail closed.
	badSplits := append([]RoyaltySplit(nil), splits...)
	badSplits[2].BPS = 499
	if _, err := AllocateRoyaltySplits(1001, badSplits); err == nil {
		t.Fatalf("expected splits summing to 9999 bps to fail")
	}

	// Missing license MUST fail closed (strictly lawful licensed/open creator content).
	data := bytes.Repeat([]byte("open-weights-tensor-block-"), 128)
	if _, _, err := ChunkAndSignManifest(ctx, pub, data, ManifestOptions{
		HashAlg:       HashBLAKE3,
		Category:      CategoryOpenModelWeights,
		Name:          "quant-tiny-7b-q4.gguf",
		LicenseID:     "",
		RoyaltySplits: splits,
	}); err == nil {
		t.Fatalf("expected missing license_id to fail closed")
	}

	// Unsupported category MUST fail closed.
	if _, _, err := ChunkAndSignManifest(ctx, pub, data, ManifestOptions{
		HashAlg:       HashBLAKE3,
		Category:      AssetCategory("unlicensed_warez"),
		Name:          "nope",
		LicenseID:     "MIT",
		RoyaltySplits: splits,
	}); err == nil {
		t.Fatalf("expected unsupported category to fail closed")
	}

	// Both SHA-256 and BLAKE3 lawful manifests verify cleanly.
	for _, alg := range []HashAlgorithm{HashBLAKE3, HashSHA256} {
		m, chunks, err := ChunkAndSignManifest(ctx, pub, data, ManifestOptions{
			HashAlg:       alg,
			Category:      CategoryColdMemoryShard,
			Name:          "augmem-cold-shard-202612.bin",
			LicenseID:     "Owner-Private-Memory",
			AccessMode:    "private",
			ChunkSize:     1024,
			PoUWSliceSize: 256,
			RoyaltySplits: splits,
		})
		if err != nil {
			t.Fatalf("ChunkAndSignManifest(%s): %v", alg, err)
		}
		if !strings.HasPrefix(m.AssetID, string(alg)+":") {
			t.Fatalf("unexpected asset_id prefix: %s", m.AssetID)
		}
		if err := m.Verify(nil); err != nil {
			t.Fatalf("manifest.Verify(%s): %v", alg, err)
		}
		if len(chunks) != len(m.Chunks) {
			t.Fatalf("chunks len mismatch")
		}
	}
}

type memSealedQueue struct {
	mu      sync.Mutex
	reports []safety.SealedLEReport
}

func (q *memSealedQueue) EnqueueSealed(_ context.Context, env safety.SealedLEReport) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.reports = append(q.reports, env)
	return nil
}

func TestSwarmSafetyHashHookFailClosedAndSealedComplianceReport(t *testing.T) {
	ctx := context.Background()
	pub, _ := addr.GenerateIdentity()

	flaggedPayload := []byte("simulated-flagged-hash-test-artifact-do-not-store-0001")
	flaggedDigest := sha256.Sum256(flaggedPayload)

	queueKEM, err := pq.GenerateHybridKEMKey()
	if err != nil {
		t.Fatalf("GenerateHybridKEMKey: %v", err)
	}
	leQ := &memSealedQueue{}
	checker := safety.NewDeterministicHashChecker("NCMEC-Test-Gate", [][]byte{flaggedDigest[:]}, nil)
	checker.AttachSealedQueue(queueKEM.PublicBytes(), leQ)

	splits := []RoyaltySplit{{RecipientID: "creator", Role: "primary_creator", BPS: 10000}}

	// Flagged asset MUST fail closed at manifest publish and enqueue a PQ-sealed LE compliance report.
	_, _, err = ChunkAndSignManifest(ctx, pub, flaggedPayload, ManifestOptions{
		HashAlg:       HashBLAKE3,
		Category:      CategoryLicensedMedia,
		Name:          "flagged-sample.bin",
		LicenseID:     "CC-BY-4.0",
		AccessMode:    "public",
		RoyaltySplits: splits,
		SafetyChecker: checker,
	})
	if err == nil {
		t.Fatalf("expected flagged asset to be blocked fail-closed by safety hash checker")
	}
	if len(leQ.reports) != 1 {
		t.Fatalf("expected 1 PQ-sealed LE compliance report, got %d", len(leQ.reports))
	}
	opened, err := safety.OpenSealedComplianceReport(queueKEM, leQ.reports[0])
	if err != nil {
		t.Fatalf("OpenSealedComplianceReport: %v", err)
	}
	if opened.MatchHash != hex.EncodeToString(flaggedDigest[:]) || opened.TargetReportChannel != "NCMEC/Cybertip.ca" {
		t.Fatalf("unexpected compliance report: %+v", opened)
	}
}

func TestE2EMultiPeerSwarmFetchTamperRejectionCRLAndPoUWStorageProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Setup CRL issuer + resolver.
	issuerPub, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	crl := safety.NewRevocationList([]ed25519.PublicKey{issuerPub})
	resolver := NewSwarmResolver(crl)

	creator, _ := addr.GenerateIdentity()
	verifier, _ := addr.GenerateIdentity()

	// 2. Create a 48 KiB lawful game world pack split into 12 chunks (4 KiB each, 512B PoUW slices).
	assetBytes := make([]byte, 48*1024)
	if _, err := rand.Read(assetBytes); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	splits := []RoyaltySplit{
		{RecipientID: "planet-creator", RecipientAddr: creator.Address(), Role: "primary_creator", BPS: 7500, ProvenanceHash: "blake3:tatooine-mesh-v1"},
		{RecipientID: "shader-modder", Role: "upstream_provenance", BPS: 1500, ProvenanceHash: "blake3:desert-skybox"},
		{RecipientID: "seeder-pool", Role: "seeder_pool", BPS: 1000},
	}

	manifest, chunks, err := ChunkAndSignManifest(ctx, creator, assetBytes, ManifestOptions{
		HashAlg:       HashBLAKE3,
		Category:      CategoryGameWorldPack,
		Name:          "tatooine-sector-pack-v1.pak",
		LicenseID:     "CC-BY-SA-4.0",
		ProvenanceURI: "vpqn://tatooine.vpqn/packs/sector-v1",
		AccessMode:    "private",
		ChunkSize:     4096,
		PoUWSliceSize: 512,
		RoyaltySplits: splits,
		Revocations:   crl,
	})
	if err != nil {
		t.Fatalf("ChunkAndSignManifest: %v", err)
	}
	if len(chunks) != 12 {
		t.Fatalf("expected 12 chunks, got %d", len(chunks))
	}

	// 3. Spin up 3 real VPQN PQ-TLS (X25519MLKEM768) swarm peers:
	//    - peerHonest1 holds all 12 verified chunks
	//    - peerHonest2 holds all 12 verified chunks
	//    - peerByzantine holds all 12 chunks initially, then tampers with EVERY chunk it serves!
	peerHonest1, err := StartSwarmPeer(PeerConfig{Revocations: crl, Resolver: resolver})
	if err != nil {
		t.Fatalf("StartSwarmPeer honest1: %v", err)
	}
	defer peerHonest1.Close()

	peerHonest2, err := StartSwarmPeer(PeerConfig{Revocations: crl, Resolver: resolver})
	if err != nil {
		t.Fatalf("StartSwarmPeer honest2: %v", err)
	}
	defer peerHonest2.Close()

	peerByzantine, err := StartSwarmPeer(PeerConfig{Revocations: crl, Resolver: resolver})
	if err != nil {
		t.Fatalf("StartSwarmPeer byzantine: %v", err)
	}
	defer peerByzantine.Close()

	for _, p := range []*SwarmPeer{peerHonest1, peerHonest2, peerByzantine} {
		if err := p.PublishAsset(ctx, manifest, chunks); err != nil {
			t.Fatalf("PublishAsset: %v", err)
		}
	}

	// Corrupt all chunks on peerByzantine to simulate an active tampering attacker.
	for i, ch := range chunks {
		bad := append([]byte(nil), ch...)
		bad[0] ^= 0xff
		bad[len(bad)-1] ^= 0xaa
		peerByzantine.InjectCorruptedChunkForTest(manifest.AssetID, i, bad)
	}

	// 4. Parallel multi-peer fetch MUST reject tampered chunks from peerByzantine, quarantine it,
	//    fail over to honest peers over PQ TLS 1.3, and assemble exact verified bytes!
	res, err := FetchAsset(ctx, manifest, FetchOptions{
		Resolver:    resolver,
		Revocations: crl,
		Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("FetchAsset failed: %v", err)
	}
	if !res.Verified || !res.PQVerified {
		t.Fatalf("expected verified + PQ-verified fetch result: %+v", res)
	}
	if !bytes.Equal(res.Data, assetBytes) {
		t.Fatalf("assembled bytes do not match original asset")
	}
	if res.TamperRejections == 0 {
		t.Fatalf("expected at least 1 tamper rejection against peerByzantine, got 0")
	}
	if res.ChunksByPeer[peerByzantine.Identity().Address()] != 0 {
		t.Fatalf("tampered chunks from peerByzantine must NEVER be accepted")
	}
	if !peerHonest1.AllLinksPQ() || !peerHonest2.AllLinksPQ() {
		t.Fatalf("expected all swarm peer connections to negotiate PQ X25519MLKEM768")
	}

	// 5. Verify live PoUW Proof-of-Storage challenge/response RPC over VPQN PQ-TLS!
	ch, err := NewStorageChallenge(manifest, verifier.Address(), 5, 3, time.Now(), 5*time.Minute)
	if err != nil {
		t.Fatalf("NewStorageChallenge: %v", err)
	}
	proof, err := RequestPoUWChallenge(ctx, manifest, peerHonest1.Record(), ch, crl)
	if err != nil {
		t.Fatalf("RequestPoUWChallenge honest1 failed: %v", err)
	}
	if peerHonest1.PoUWServed() != 1 {
		t.Fatalf("expected honest1 PoUWServed=1, got %d", peerHonest1.PoUWServed())
	}

	// Byzantine peer with corrupted chunk MUST FAIL PoUW verification fail-closed!
	if _, err := RequestPoUWChallenge(ctx, manifest, peerByzantine.Record(), ch, crl); err == nil {
		t.Fatalf("expected Byzantine peer with corrupted chunk to fail PoUW challenge")
	}

	// Tampering with slice bytes or replaying proof against a different challenge MUST fail closed!
	tamperedProof := *proof
	tamperedProof.SliceBytes = append([]byte(nil), proof.SliceBytes...)
	tamperedProof.SliceBytes[0] ^= 0x01
	if err := VerifyStorageProof(manifest, ch, &tamperedProof, crl, time.Now()); err == nil {
		t.Fatalf("expected tampered PoUW proof to fail verification")
	}
	chOther, _ := NewStorageChallenge(manifest, verifier.Address(), 5, 3, time.Now(), 5*time.Minute)
	if err := VerifyStorageProof(manifest, chOther, proof, crl, time.Now()); err == nil {
		t.Fatalf("expected PoUW proof replayed against different challenge_id to fail")
	}

	// 6. Convert verified PoUW proof into a vpqn-ledger-compatible settlement receipt (strict 10,000 bps!).
	receipt, err := BuildPoUWSettlementReceipt(manifest, proof, 10_003, "testnet_credits", 1500)
	if err != nil {
		t.Fatalf("BuildPoUWSettlementReceipt: %v", err)
	}
	var bpsSum uint32
	var microSum uint64
	seederFound := false
	for _, a := range receipt.Allocations {
		bpsSum += uint32(a.Split.BPS)
		microSum += a.Microcredits
		if a.Split.Role == "pouw_verified_seeder" && a.Split.RecipientAddr == peerHonest1.Identity().Address() {
			seederFound = true
		}
	}
	if bpsSum != 10_000 {
		t.Fatalf("expected receipt bps sum 10000, got %d", bpsSum)
	}
	if microSum != 10_003 {
		t.Fatalf("expected zero rounding loss total 10003, got %d", microSum)
	}
	if !seederFound {
		t.Fatalf("expected verified seeder payout in PoUW settlement receipt")
	}

	// 7. CRL revocation immediately evicts peerHonest1 from resolver AND fails PoUW verification!
	revCert, err := safety.IssueRevocationCert(
		issuerPub, issuerPriv,
		peerHonest1.Identity().Address(), peerHonest1.Identity().SignPub,
		"bond-seeder-01", safety.ReasonIllegalAbuse, 1, time.Now(),
	)
	if err != nil {
		t.Fatalf("IssueRevocationCert: %v", err)
	}
	if err := crl.Apply(revCert); err != nil {
		t.Fatalf("crl.Apply: %v", err)
	}
	for _, rec := range resolver.ResolveAsset(manifest.AssetID) {
		if rec.PeerAddr == peerHonest1.Identity().Address() {
			t.Fatalf("revoked peerHonest1 must be immediately evicted from SwarmResolver")
		}
	}
	if err := VerifyStorageProof(manifest, ch, proof, crl, time.Now()); err == nil {
		t.Fatalf("expected PoUW proof from CRL-revoked seeder to fail closed")
	}
}

func TestDisjointMultiPeerParallelAssemblySHA256(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	resolver := NewSwarmResolver(nil)
	creator, _ := addr.GenerateIdentity()

	raw := make([]byte, 32*1024)
	if _, err := rand.Read(raw); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	manifest, chunks, err := ChunkAndSignManifest(ctx, creator, raw, ManifestOptions{
		HashAlg:       HashSHA256,
		Category:      CategoryOpenModelWeights,
		Name:          "quant-embed-v1.safetensors",
		LicenseID:     "Apache-2.0",
		AccessMode:    "private",
		ChunkSize:     4096,
		PoUWSliceSize: 1024,
		RoyaltySplits: []RoyaltySplit{
			{RecipientID: "open-ml-lab", Role: "primary_creator", BPS: 8500},
			{RecipientID: "swarm-seeders", Role: "seeder_pool", BPS: 1500},
		},
	})
	if err != nil {
		t.Fatalf("ChunkAndSignManifest: %v", err)
	}

	peerEven, err := StartSwarmPeer(PeerConfig{Resolver: resolver})
	if err != nil {
		t.Fatalf("StartSwarmPeer even: %v", err)
	}
	defer peerEven.Close()
	peerOdd, err := StartSwarmPeer(PeerConfig{Resolver: resolver})
	if err != nil {
		t.Fatalf("StartSwarmPeer odd: %v", err)
	}
	defer peerOdd.Close()

	evenMap := make(map[int][]byte)
	oddMap := make(map[int][]byte)
	for i, ch := range chunks {
		if i%2 == 0 {
			evenMap[i] = ch
		} else {
			oddMap[i] = ch
		}
	}
	if err := peerEven.PublishPartialAsset(manifest, evenMap); err != nil {
		t.Fatalf("PublishPartialAsset even: %v", err)
	}
	if err := peerOdd.PublishPartialAsset(manifest, oddMap); err != nil {
		t.Fatalf("PublishPartialAsset odd: %v", err)
	}

	res, err := FetchAsset(ctx, manifest, FetchOptions{
		Resolver:    resolver,
		Concurrency: 4,
	})
	if err != nil {
		t.Fatalf("FetchAsset disjoint: %v", err)
	}
	if !bytes.Equal(res.Data, raw) {
		t.Fatalf("disjoint assembled asset mismatch")
	}
	if res.ChunksByPeer[peerEven.Identity().Address()] != 4 || res.ChunksByPeer[peerOdd.Identity().Address()] != 4 {
		t.Fatalf("expected 4 chunks from each complementary peer, got %+v", res.ChunksByPeer)
	}
}
