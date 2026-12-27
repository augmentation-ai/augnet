// Package signedfeed implements cryptographically signed, hash-chained creator social
// feeds (`signed_feed`) served over zero-exposed-port *.vpqn circuits with follower pull
// and tamper-evident chain verification.
package signedfeed

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/service"
)

const genesisPostHash = "0000000000000000000000000000000000000000000000000000000000000000"

// SignedPost is a single immutable, Ed25519-signed, hash-chained entry in a creator's *.vpqn feed.
type SignedPost struct {
	Seq           uint64            `json:"seq"`
	PrevHash      string            `json:"prev_hash"`
	PostHash      string            `json:"post_hash"`
	AuthorAddr    string            `json:"author_addr"`
	AuthorSignPub ed25519.PublicKey `json:"author_sign_pub"`
	AuthorKEMPub  []byte            `json:"author_kem_pub"`
	Title         string            `json:"title"`
	Body          string            `json:"body"`
	Tags          []string          `json:"tags,omitempty"`
	CreatedAt     int64             `json:"created_at"`
	Signature     []byte            `json:"signature"`
}

func (p *SignedPost) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-signed-feed-post-v1\x00")
	var nums [16]byte
	binary.BigEndian.PutUint64(nums[0:8], p.Seq)
	binary.BigEndian.PutUint64(nums[8:16], uint64(p.CreatedAt))
	b.Write(nums[:])
	b.WriteString(p.PrevHash)
	b.WriteByte(0)
	b.WriteString(p.AuthorAddr)
	b.WriteByte(0)
	b.WriteString(p.Title)
	b.WriteByte(0)
	b.WriteString(p.Body)
	b.WriteByte(0)
	for _, t := range p.Tags {
		b.WriteString(t)
		b.WriteByte(',')
	}
	b.Write(p.AuthorSignPub)
	b.Write(p.AuthorKEMPub)
	return b.Bytes()
}

func (p *SignedPost) computeHash() string {
	sum := sha256.Sum256(p.canonicalPayload())
	return hex.EncodeToString(sum[:])
}

// Verify checks self-certifying author binding, PostHash integrity, and Ed25519 signature.
func (p *SignedPost) Verify(expectedAuthorAddr string) error {
	if !strings.EqualFold(p.AuthorAddr, strings.TrimSpace(expectedAuthorAddr)) {
		return fmt.Errorf("signedfeed: post %d author %q != expected %q", p.Seq, p.AuthorAddr, expectedAuthorAddr)
	}
	if err := addr.VerifyBinding(p.AuthorAddr, p.AuthorSignPub, p.AuthorKEMPub); err != nil {
		return fmt.Errorf("signedfeed: post %d self-certifying binding failed: %w", p.Seq, err)
	}
	if p.computeHash() != p.PostHash {
		return fmt.Errorf("signedfeed: post %d hash mismatch (content altered)", p.Seq)
	}
	if len(p.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(p.AuthorSignPub, p.canonicalPayload(), p.Signature) {
		return fmt.Errorf("signedfeed: post %d signature invalid", p.Seq)
	}
	return nil
}

// VerifyFeedChain validates an entire sequence of posts: monotonic seq 1..N, unbroken PrevHash chain,
// and cryptographic signature verification for every single post.
func VerifyFeedChain(expectedAuthorAddr string, posts []SignedPost) error {
	prev := genesisPostHash
	for i := range posts {
		p := &posts[i]
		wantSeq := uint64(i + 1)
		if p.Seq != wantSeq {
			return fmt.Errorf("signedfeed: sequence break at index %d (got seq=%d, want %d)", i, p.Seq, wantSeq)
		}
		if p.PrevHash != prev {
			return fmt.Errorf("signedfeed: hash chain broken at seq=%d", p.Seq)
		}
		if err := p.Verify(expectedAuthorAddr); err != nil {
			return err
		}
		prev = p.PostHash
	}
	return nil
}

// CreatorFeed holds a creator's append-only signed post log.
type CreatorFeed struct {
	id    *addr.Identity
	mu    sync.RWMutex
	posts []SignedPost
}

func NewCreatorFeed(id *addr.Identity) *CreatorFeed {
	return &CreatorFeed{id: id}
}

func (f *CreatorFeed) PublishPost(title, body string, tags []string, now time.Time) (*SignedPost, error) {
	if strings.TrimSpace(body) == "" {
		return nil, errors.New("signedfeed: post body cannot be empty")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	prev := genesisPostHash
	if len(f.posts) > 0 {
		prev = f.posts[len(f.posts)-1].PostHash
	}
	p := SignedPost{
		Seq:           uint64(len(f.posts) + 1),
		PrevHash:      prev,
		AuthorAddr:    f.id.Address(),
		AuthorSignPub: append([]byte(nil), f.id.SignPub...),
		AuthorKEMPub:  f.id.KEMPubBytes(),
		Title:         title,
		Body:          body,
		Tags:          append([]string(nil), tags...),
		CreatedAt:     now.UTC().Unix(),
	}
	p.PostHash = p.computeHash()
	p.Signature = f.id.Sign(p.canonicalPayload())
	f.posts = append(f.posts, p)
	cp := p
	return &cp, nil
}

// ExposeOverVPQN serves this signed feed over a zero-exposed-port 3-hop *.vpqn circuit.
func (f *CreatorFeed) ExposeOverVPQN(
	ctx context.Context,
	path []onion.HopSpec,
	attestation *safety.PublisherAttestation,
) (*service.Publisher, error) {
	mode := service.AccessPublic
	if attestation == nil {
		mode = service.AccessPrivate
	}
	return service.Expose(ctx, service.ExposeConfig{
		Identity:    f.id,
		Path:        path,
		ServiceKind: service.KindSignedFeed,
		Profile:     safety.ProfileTypedAPI,
		AccessMode:  mode,
		Attestation: attestation,
		Tools: []service.ToolSpec{
			{Name: "pull_feed", Description: "Pull cryptographically signed hash-chained creator posts"},
		},
		Handler: func(ctx context.Context, req service.Envelope) (service.Envelope, error) {
			f.mu.RLock()
			snapshot := append([]SignedPost(nil), f.posts...)
			f.mu.RUnlock()
			payload, _ := json.Marshal(map[string]any{
				"author_addr": f.id.Address(),
				"posts":       snapshot,
			})
			return service.Envelope{
				Kind:        service.KindSignedFeed,
				Status:      200,
				ContentType: "application/json",
				Payload:     payload,
			}, nil
		},
	})
}

// VerifiedFeedSnapshot is the follower-side verified, untrusted-data-tagged feed result.
type VerifiedFeedSnapshot struct {
	Untrusted     bool         `json:"untrusted"`
	TrustBoundary string       `json:"trust_boundary"`
	AuthorAddr    string       `json:"author_addr"`
	PQVerified    bool         `json:"pq_verified"`
	CircuitHops   int          `json:"circuit_hops"`
	Posts         []SignedPost `json:"posts"`
}

// PullAndVerifyFeed fetches a creator's feed over a 3-hop PQ onion circuit and verifies every
// signature and hash-chain link before returning.
func PullAndVerifyFeed(
	ctx context.Context,
	follower *addr.Identity,
	path []onion.HopSpec,
	creatorAddr string,
	crl *safety.RevocationList,
) (*VerifiedFeedSnapshot, error) {
	cli := service.NewClient(service.ClientConfig{
		Identity:    follower,
		Path:        path,
		Revocations: crl,
	})
	resp, err := cli.Visit(ctx, creatorAddr, service.Envelope{
		Kind:        service.KindSignedFeed,
		Action:      "pull_feed",
		Method:      "GET",
		Path:        "/feed",
		ContentType: "application/json",
	})
	if err != nil {
		return nil, err
	}
	var wire struct {
		AuthorAddr string       `json:"author_addr"`
		Posts      []SignedPost `json:"posts"`
	}
	if err := json.Unmarshal([]byte(resp.Data), &wire); err != nil {
		return nil, fmt.Errorf("signedfeed: decode feed payload: %w", err)
	}
	if err := VerifyFeedChain(resp.SourceAddress, wire.Posts); err != nil {
		return nil, err
	}
	return &VerifiedFeedSnapshot{
		Untrusted:     resp.Untrusted,
		TrustBoundary: resp.TrustBoundary,
		AuthorAddr:    resp.SourceAddress,
		PQVerified:    resp.PQVerified,
		CircuitHops:   resp.CircuitHops,
		Posts:         wire.Posts,
	}, nil
}
