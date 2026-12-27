package storefront

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/service"
)

func TestSelfHostedStorefrontManifestBotCookieAnd10000BpsRoyaltySplit(t *testing.T) {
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

	storeID, _ := addr.GenerateIdentity()
	buyerID, _ := addr.GenerateIdentity()
	thiefID, _ := addr.GenerateIdentity()

	att, _ := safety.IssuePublisherAttestation(issuerPub, issuerPriv, storeID.Address(), storeID.SignPub, "bond-store-01", 10_000, safety.ProfileMCP, time.Now(), time.Hour)

	// Invalid royalty split (does not sum to 10,000 bps) MUST be rejected at startup!
	if _, err := ExposeStorefront(ctx, StorefrontConfig{
		Identity:    storeID,
		Path:        path,
		StoreName:   "Bad Split Store",
		Attestation: att,
		Catalog: []CatalogItem{
			{
				ItemID:            "bad-1",
				Title:             "Broken",
				PriceMicrocredits: 1000,
				SettlementRail:    "testnet_credits",
				RoyaltySplits: []RoyaltySplitSpec{
					{RecipientID: "creator", Role: "primary_creator", Bps: 9000},
				},
			},
		},
	}); err == nil {
		t.Fatalf("expected storefront with royalty splits != 10000 bps to fail closed")
	}

	// Valid self-hosted artist/dataset storefront with exact 10,000-bps 3-way provenance royalty split!
	sf, err := ExposeStorefront(ctx, StorefrontConfig{
		Identity:    storeID,
		Path:        path,
		StoreName:   "Nebula Audio & Dataset Studio",
		Attestation: att,
		Catalog: []CatalogItem{
			{
				ItemID:            "synth-pack-01",
				Title:             "Quantum Modular Synth Pack v1",
				Category:          "audio",
				PriceMicrocredits: 1001, // intentionally non-divisible to verify zero-rounding-loss remainder!
				SettlementRail:    "testnet_credits",
				ProvenanceHash:    "blake3:nebula-synth-pack-01",
				RoyaltySplits: []RoyaltySplitSpec{
					{RecipientID: "artist-nebula", Role: "primary_creator", Bps: 7000, ProvenanceHash: "blake3:nebula-orig"},
					{RecipientID: "sample-pack-upstream", Role: "upstream_provenance", Bps: 2500, ProvenanceHash: "blake3:upstream-dag"},
					{RecipientID: "quantnet-relay-pool", Role: "relay_fee", Bps: 500},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ExposeStorefront: %v", err)
	}
	defer sf.Close()
	if sf.ListeningPorts() != 0 {
		t.Fatalf("expected 0 listening ports on storefront, got %d", sf.ListeningPorts())
	}

	// Buyer uses local AES-256-GCM EncryptedCookieJar + Client.
	var jarKey [32]byte
	rand.Read(jarKey[:])
	jar, _ := service.NewEncryptedCookieJar(jarKey[:])
	buyerCli := service.NewClient(service.ClientConfig{
		Identity:    buyerID,
		Path:        path,
		Revocations: crl,
		CookieJar:   jar,
	})

	// 1. Discover signed MCP-over-.vpqn Tool Discovery manifest (browse / tip / commission / buy_license).
	manifest, err := buyerCli.DiscoverManifest(ctx, storeID.Address())
	if err != nil {
		t.Fatalf("DiscoverManifest: %v", err)
	}
	if len(manifest.Tools) < 4 {
		t.Fatalf("expected browse/tip/commission/buy_license tools in manifest, got %d", len(manifest.Tools))
	}

	// 2. Browse catalog -> storefront mints an origin-bound, key-bound BotCookie bound to buyerID!
	browseRes, err := BrowseStore(ctx, buyerCli, buyerID, storeID.Address())
	if err != nil {
		t.Fatalf("BrowseStore: %v", err)
	}
	if len(browseRes.Catalog) != 1 || browseRes.IssuedCookie == nil {
		t.Fatalf("expected 1 catalog item + issued BotCookie, got %+v", browseRes)
	}

	// 3. Purchase license -> automatically presents BotCookie PoP and receives signed 10,000-bps
	//    vpqn-ledger-compatible Provenance Royalty Split Settlement Receipt!
	receipt, err := BuyLicense(ctx, buyerCli, storeID.Address(), "synth-pack-01")
	if err != nil {
		t.Fatalf("BuyLicense: %v", err)
	}
	if err := receipt.Verify(storeID.Address(), storeID.SignPub); err != nil {
		t.Fatalf("receipt.Verify failed: %v", err)
	}
	if receipt.TotalMicrocredits != 1001 || len(receipt.Allocations) != 3 {
		t.Fatalf("unexpected receipt allocations: %+v", receipt)
	}
	if receipt.Allocations[0].AmountMicrocredits != 701 ||
		receipt.Allocations[1].AmountMicrocredits != 250 ||
		receipt.Allocations[2].AmountMicrocredits != 50 {
		t.Fatalf("zero-rounding-loss split mismatch: %+v", receipt.Allocations)
	}

	// 4. Thief stealing the BotCookie MUST fail proof-of-possession on buy_license!
	thiefJar, _ := service.NewEncryptedCookieJar(jarKey[:])
	_ = thiefJar.Store(browseRes.IssuedCookie)
	thiefCli := service.NewClient(service.ClientConfig{
		Identity:    thiefID,
		Path:        path,
		Revocations: crl,
		CookieJar:   thiefJar,
	})
	if _, err := BuyLicense(ctx, thiefCli, storeID.Address(), "synth-pack-01"); err == nil {
		t.Fatalf("expected stolen BotCookie buy_license attempt by thief to fail")
	}
}
