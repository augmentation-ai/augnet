// Package storefront implements self-hosted *.vpqn artist/tool/dataset storefronts
// combining signed MCP-over-.vpqn Tool Discovery manifests (browse/tip/commission/buy_license),
// origin+key-bound BotCookies, and automatic vpqn-ledger-compatible 10,000-bps Provenance
// Royalty Split micro-settlement receipts.
package storefront

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/service"
)

// RoyaltySplitSpec mirrors vpqn-ledger's native atomic multi-recipient Provenance Royalty Split.
// All Bps values for an item MUST sum strictly to 10,000 (100.00%).
type RoyaltySplitSpec struct {
	RecipientID    string `json:"recipient_id"`
	Role           string `json:"role"` // primary_creator | upstream_provenance | relay_fee
	Bps            uint16 `json:"bps"`
	ProvenanceHash string `json:"provenance_hash,omitempty"`
}

type RoyaltyAllocation struct {
	RecipientID        string `json:"recipient_id"`
	Role               string `json:"role"`
	Bps                uint16 `json:"bps"`
	AmountMicrocredits uint64 `json:"amount_microcredits"`
	ProvenanceHash     string `json:"provenance_hash,omitempty"`
}

// AllocateSplits validates sum(bps)==10000 and computes exact microcredit shares with zero
// rounding loss (matching vpqn-ledger's allocate_royalty_splits byte-for-byte).
func AllocateSplits(total uint64, splits []RoyaltySplitSpec) ([]RoyaltyAllocation, error) {
	if len(splits) == 0 {
		return nil, errors.New("storefront: royalty splits[] must not be empty")
	}
	var sumBps uint32
	for _, s := range splits {
		if s.Bps == 0 {
			return nil, fmt.Errorf("storefront: split for %q must have bps > 0", s.RecipientID)
		}
		sumBps += uint32(s.Bps)
	}
	if sumBps != 10_000 {
		return nil, fmt.Errorf("storefront: royalty splits bps sum to %d, must equal 10000", sumBps)
	}
	out := make([]RoyaltyAllocation, len(splits))
	var distributed uint64
	for i, s := range splits {
		share := (total * uint64(s.Bps)) / 10_000
		out[i] = RoyaltyAllocation{
			RecipientID:        s.RecipientID,
			Role:               s.Role,
			Bps:                s.Bps,
			AmountMicrocredits: share,
			ProvenanceHash:     s.ProvenanceHash,
		}
		distributed += share
	}
	if rem := total - distributed; rem > 0 {
		out[0].AmountMicrocredits += rem
	}
	return out, nil
}

type CatalogItem struct {
	ItemID            string             `json:"item_id"`
	Title             string             `json:"title"`
	Category          string             `json:"category,omitempty"`
	PriceMicrocredits uint64             `json:"price_microcredits"`
	SettlementRail    string             `json:"settlement_rail"` // "fiat_usage_credits" or "testnet_credits"
	ProvenanceHash    string             `json:"provenance_hash,omitempty"`
	RoyaltySplits     []RoyaltySplitSpec `json:"royalty_splits"`
}

// SettlementReceipt is a signed, vpqn-ledger-compatible Proof-of-Compute micro-settlement
// receipt carrying the exact 10,000-bps provenance royalty allocation.
type SettlementReceipt struct {
	ReceiptID         string              `json:"receipt_id"`
	NullifierHex      string              `json:"nullifier_hex"`
	ServiceVPQNAddr   string              `json:"service_vpqn_addr"`
	ToolName          string              `json:"tool_name"`
	ItemID            string              `json:"item_id"`
	TotalMicrocredits uint64              `json:"total_microcredits"`
	SettlementRail    string              `json:"settlement_rail"`
	Allocations       []RoyaltyAllocation `json:"allocations"`
	IssuedAt          int64               `json:"issued_at"`
	StoreSignature    []byte              `json:"store_signature"`
}

func (r *SettlementReceipt) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-storefront-receipt-v1\x00")
	b.WriteString(r.ReceiptID)
	b.WriteByte(0)
	b.WriteString(r.NullifierHex)
	b.WriteByte(0)
	b.WriteString(r.ServiceVPQNAddr)
	b.WriteByte(0)
	b.WriteString(r.ToolName)
	b.WriteByte(0)
	b.WriteString(r.ItemID)
	b.WriteByte(0)
	b.WriteString(r.SettlementRail)
	var nums [16]byte
	binary.BigEndian.PutUint64(nums[0:8], r.TotalMicrocredits)
	binary.BigEndian.PutUint64(nums[8:16], uint64(r.IssuedAt))
	b.Write(nums[:])
	ab, _ := json.Marshal(r.Allocations)
	b.Write(ab)
	return b.Bytes()
}

func (r *SettlementReceipt) Verify(expectedStoreAddr string, storePub ed25519.PublicKey) error {
	if !strings.EqualFold(r.ServiceVPQNAddr, strings.TrimSpace(expectedStoreAddr)) {
		return errors.New("storefront: receipt store address mismatch")
	}
	var sumBps uint32
	var sumAmt uint64
	for _, a := range r.Allocations {
		sumBps += uint32(a.Bps)
		sumAmt += a.AmountMicrocredits
	}
	if sumBps != 10_000 || sumAmt != r.TotalMicrocredits {
		return fmt.Errorf("storefront: receipt conservation failed (bps=%d amt=%d want=%d)", sumBps, sumAmt, r.TotalMicrocredits)
	}
	if len(r.StoreSignature) != ed25519.SignatureSize ||
		!ed25519.Verify(storePub, r.canonicalPayload(), r.StoreSignature) {
		return errors.New("storefront: receipt signature invalid")
	}
	return nil
}

type StorefrontConfig struct {
	Identity    *addr.Identity
	Path        []onion.HopSpec
	StoreName   string
	Attestation *safety.PublisherAttestation
	Catalog     []CatalogItem
}

type Storefront struct {
	pub *service.Publisher
}

func (s *Storefront) Address() string   { return s.pub.Address() }
func (s *Storefront) ListeningPorts() int { return s.pub.ListeningPorts() }
func (s *Storefront) Close() error      { return s.pub.Close() }

// ExposeStorefront launches a zero-exposed-port *.vpqn storefront with signed MCP tool discovery,
// BotCookie issuance/enforcement, and automatic 10,000-bps provenance royalty receipts.
func ExposeStorefront(ctx context.Context, cfg StorefrontConfig) (*Storefront, error) {
	if cfg.Identity == nil {
		return nil, errors.New("storefront: Identity required")
	}
	byID := make(map[string]CatalogItem, len(cfg.Catalog))
	for _, item := range cfg.Catalog {
		if _, err := AllocateSplits(item.PriceMicrocredits, item.RoyaltySplits); err != nil {
			return nil, fmt.Errorf("storefront: item %q invalid royalty splits: %w", item.ItemID, err)
		}
		byID[item.ItemID] = item
	}

	tools := []service.ToolSpec{
		{
			Name:        "browse",
			Description: "Browse structured storefront catalog and receive an origin-bound session BotCookie",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"buyer_pub_hex":{"type":"string"}}}`),
		},
		{
			Name:              "tip",
			Description:       "Send a verifiable micro-tip to the creator",
			InputSchema:       json.RawMessage(`{"type":"object","properties":{"amount":{"type":"integer"}},"required":["amount"]}`),
			PriceMicrocredits: 100,
			SettlementRail:    "testnet_credits",
		},
		{
			Name:              "commission",
			Description:       "Request a custom commission with signed provenance terms",
			InputSchema:       json.RawMessage(`{"type":"object","properties":{"brief":{"type":"string"}},"required":["brief"]}`),
			PriceMicrocredits: 5000,
			SettlementRail:    "testnet_credits",
		},
		{
			Name:           "buy_license",
			Description:    "Purchase a license with automatic 10,000-bps provenance royalty split receipt",
			InputSchema:    json.RawMessage(`{"type":"object","properties":{"item_id":{"type":"string"}},"required":["item_id"]}`),
			SettlementRail: "testnet_credits",
		},
	}

	mode := service.AccessPublic
	if cfg.Attestation == nil {
		mode = service.AccessPrivate
	}

	pub, err := service.Expose(ctx, service.ExposeConfig{
		Identity:    cfg.Identity,
		Path:        cfg.Path,
		ServiceKind: service.KindStorefront,
		Profile:     safety.ProfileMCP,
		AccessMode:  mode,
		Attestation: cfg.Attestation,
		Tools:       tools,
		Handler: func(ctx context.Context, req service.Envelope) (service.Envelope, error) {
			var rpc struct {
				JSONRPC string         `json:"jsonrpc"`
				ID      any            `json:"id"`
				Method  string         `json:"method"`
				Params  map[string]any `json:"params"`
			}
			if err := json.Unmarshal(req.Payload, &rpc); err != nil {
				return service.Envelope{Status: 400, Error: "invalid mcp jsonrpc"}, nil
			}
			tool, _ := rpc.Params["name"].(string)
			args, _ := rpc.Params["arguments"].(map[string]any)

			switch tool {
			case "browse":
				var ck *service.BotCookie
				if pubHex, _ := args["buyer_pub_hex"].(string); pubHex != "" {
					if rawPub, err := hex.DecodeString(pubHex); err == nil && len(rawPub) == ed25519.PublicKeySize {
						ck, _ = service.IssueBotCookie(cfg.Identity, ed25519.PublicKey(rawPub), "storefront-cart", []string{"browse", "tip", "commission", "buy_license"}, 20, time.Now(), time.Hour)
					}
				}
				body, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      rpc.ID,
					"result": map[string]any{
						"store_name": cfg.StoreName,
						"catalog":    cfg.Catalog,
					},
				})
				return service.Envelope{
					Kind:        service.KindStorefront,
					Status:      200,
					ContentType: "application/json",
					Cookie:      ck,
					Payload:     body,
				}, nil

			case "buy_license":
				if req.Cookie == nil {
					return service.Envelope{Status: 401, Error: "verified session bot_cookie required for purchase"}, nil
				}
				itemID, _ := args["item_id"].(string)
				item, ok := byID[itemID]
				if !ok {
					return service.Envelope{Status: 404, Error: "catalog item not found"}, nil
				}
				allocs, err := AllocateSplits(item.PriceMicrocredits, item.RoyaltySplits)
				if err != nil {
					return service.Envelope{Status: 500, Error: err.Error()}, nil
				}
				var nb [32]byte
				_, _ = rand.Read(nb[:])
				recIDSum := sha256.Sum256(append([]byte(itemID), nb[:]...))
				rec := SettlementReceipt{
					ReceiptID:         "rcpt_" + hex.EncodeToString(recIDSum[:12]),
					NullifierHex:      hex.EncodeToString(nb[:]),
					ServiceVPQNAddr:   cfg.Identity.Address(),
					ToolName:          "buy_license",
					ItemID:            item.ItemID,
					TotalMicrocredits: item.PriceMicrocredits,
					SettlementRail:    item.SettlementRail,
					Allocations:       allocs,
					IssuedAt:          time.Now().UTC().Unix(),
				}
				rec.StoreSignature = cfg.Identity.Sign(rec.canonicalPayload())
				body, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      rpc.ID,
					"result":  rec,
				})
				return service.Envelope{
					Kind:        service.KindStorefront,
					Status:      200,
					ContentType: "application/json",
					Payload:     body,
				}, nil

			default:
				return service.Envelope{Status: 404, Error: "unsupported storefront tool: " + tool}, nil
			}
		},
	})
	if err != nil {
		return nil, err
	}
	return &Storefront{pub: pub}, nil
}

type BrowseResult struct {
	StoreName    string             `json:"store_name"`
	Catalog      []CatalogItem      `json:"catalog"`
	IssuedCookie *service.BotCookie `json:"issued_cookie,omitempty"`
}

func BrowseStore(ctx context.Context, cli *service.Client, buyer *addr.Identity, storeAddr string) (*BrowseResult, error) {
	resp, err := cli.CallMCP(ctx, storeAddr, "browse", map[string]any{
		"buyer_pub_hex": buyer.SignPubHex(),
	})
	if err != nil {
		return nil, err
	}
	var rpc struct {
		Result BrowseResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(resp.Data), &rpc); err != nil {
		return nil, err
	}
	rpc.Result.IssuedCookie = resp.IssuedCookie
	return &rpc.Result, nil
}

func BuyLicense(ctx context.Context, cli *service.Client, storeAddr, itemID string) (*SettlementReceipt, error) {
	resp, err := cli.CallMCP(ctx, storeAddr, "buy_license", map[string]any{"item_id": itemID})
	if err != nil {
		return nil, err
	}
	var rpc struct {
		Result SettlementReceipt `json:"result"`
	}
	if err := json.Unmarshal([]byte(resp.Data), &rpc); err != nil {
		return nil, err
	}
	return &rpc.Result, nil
}
