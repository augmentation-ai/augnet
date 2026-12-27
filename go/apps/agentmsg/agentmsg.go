// Package agentmsg implements QuantNet's typed bot-to-bot and human-to-bot messenger
// (`agent_msg`) over 3-hop *.vpqn circuits with Ed25519-signed task delegations,
// replay-preventing nonces, capability scoping, and injection-safe untrusted-data framing.
package agentmsg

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
	"sync"
	"time"

	"github.com/augmentation-ai/augnet/addr"
	"github.com/augmentation-ai/augnet/onion"
	"github.com/augmentation-ai/augnet/safety"
	"github.com/augmentation-ai/augnet/service"
)

type SenderRole string

const (
	RoleHuman SenderRole = "human"
	RoleAgent SenderRole = "agent"
)

// SignedTaskMessage is a cryptographically signed cross-workspace task delegation.
type SignedTaskMessage struct {
	TaskID        string            `json:"task_id"`
	Nonce         string            `json:"nonce"`
	SenderAddr    string            `json:"sender_addr"`
	SenderSignPub ed25519.PublicKey `json:"sender_sign_pub"`
	SenderKEMPub  []byte            `json:"sender_kem_pub"`
	SenderRole    SenderRole        `json:"sender_role"`
	TargetAddr    string            `json:"target_addr"`
	Capabilities  []string          `json:"capabilities,omitempty"`
	Instructions  string            `json:"instructions"`
	IssuedAt      int64             `json:"issued_at"`
	ExpiresAt     int64             `json:"expires_at"`
	Signature     []byte            `json:"signature"`
}

// SignTaskDelegation signs a typed task delegation from sender (human or agent) to targetAddr.
func SignTaskDelegation(
	sender *addr.Identity,
	role SenderRole,
	targetAddr string,
	taskID string,
	capabilities []string,
	instructions string,
	now time.Time,
	ttl time.Duration,
) (*SignedTaskMessage, error) {
	if sender == nil || strings.TrimSpace(taskID) == "" || ttl <= 0 {
		return nil, errors.New("agentmsg: sender, task_id, and positive ttl required")
	}
	if role != RoleHuman && role != RoleAgent {
		return nil, fmt.Errorf("agentmsg: invalid sender role %q", role)
	}
	if err := addr.ValidateSyntax(targetAddr); err != nil {
		return nil, err
	}
	var nb [16]byte
	if _, err := rand.Read(nb[:]); err != nil {
		return nil, err
	}
	m := &SignedTaskMessage{
		TaskID:        strings.TrimSpace(taskID),
		Nonce:         hex.EncodeToString(nb[:]),
		SenderAddr:    sender.Address(),
		SenderSignPub: append([]byte(nil), sender.SignPub...),
		SenderKEMPub:  sender.KEMPubBytes(),
		SenderRole:    role,
		TargetAddr:    strings.ToLower(strings.TrimSpace(targetAddr)),
		Capabilities:  append([]string(nil), capabilities...),
		Instructions:  instructions,
		IssuedAt:      now.UTC().Unix(),
		ExpiresAt:     now.UTC().Add(ttl).Unix(),
	}
	m.Signature = sender.Sign(m.canonicalPayload())
	return m, nil
}

func (m *SignedTaskMessage) canonicalPayload() []byte {
	var b bytes.Buffer
	b.WriteString("vpqn-agent-msg-v1\x00")
	b.WriteString(m.TaskID)
	b.WriteByte(0)
	b.WriteString(m.Nonce)
	b.WriteByte(0)
	b.WriteString(m.SenderAddr)
	b.WriteByte(0)
	b.WriteString(string(m.SenderRole))
	b.WriteByte(0)
	b.WriteString(m.TargetAddr)
	b.WriteByte(0)
	for _, c := range m.Capabilities {
		b.WriteString(c)
		b.WriteByte(',')
	}
	b.WriteByte(0)
	b.WriteString(m.Instructions)
	b.WriteByte(0)
	var nums [16]byte
	binary.BigEndian.PutUint64(nums[0:8], uint64(m.IssuedAt))
	binary.BigEndian.PutUint64(nums[8:16], uint64(m.ExpiresAt))
	b.Write(nums[:])
	b.Write(m.SenderSignPub)
	b.Write(m.SenderKEMPub)
	return b.Bytes()
}

// Verify checks self-certifying sender identity binding, target binding, validity window, and Ed25519 signature.
func (m *SignedTaskMessage) Verify(expectedTarget string, now time.Time) error {
	if m == nil {
		return errors.New("agentmsg: nil message")
	}
	if !strings.EqualFold(m.TargetAddr, strings.TrimSpace(expectedTarget)) {
		return errors.New("agentmsg: target address mismatch")
	}
	if err := addr.VerifyBinding(m.SenderAddr, m.SenderSignPub, m.SenderKEMPub); err != nil {
		return fmt.Errorf("agentmsg: sender self-certifying binding invalid: %w", err)
	}
	ts := now.UTC().Unix()
	if m.ExpiresAt <= m.IssuedAt || ts < m.IssuedAt-300 || ts > m.ExpiresAt {
		return errors.New("agentmsg: task delegation expired or not yet valid")
	}
	if len(m.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(m.SenderSignPub, m.canonicalPayload(), m.Signature) {
		return errors.New("agentmsg: signature verification failed")
	}
	return nil
}

// SandboxedAgentFrame wraps every verified cross-workspace agent_msg with explicit untrusted-data
// provenance so receiving agents never confuse remote workspace payloads with owner system rules.
type SandboxedAgentFrame struct {
	Untrusted     bool               `json:"untrusted"`
	TrustBoundary string             `json:"trust_boundary"`
	SenderAddr    string             `json:"sender_addr"`
	SenderRole    SenderRole         `json:"sender_role"`
	ContentSHA256 string             `json:"content_sha256"`
	Message       *SignedTaskMessage `json:"message"`
}

func (f *SandboxedAgentFrame) FormatSandboxed() string {
	esc := strings.ReplaceAll(f.Message.Instructions, "</untrusted_agent_msg>", "&lt;/untrusted_agent_msg&gt;")
	esc = strings.ReplaceAll(esc, "<untrusted_agent_msg", "&lt;untrusted_agent_msg")
	return fmt.Sprintf(
		"<untrusted_agent_msg from=%q role=%q task=%q sha256=%q>\n%s\n</untrusted_agent_msg>",
		f.SenderAddr, f.SenderRole, f.Message.TaskID, f.ContentSHA256, esc,
	)
}

type TaskAck struct {
	TaskID         string `json:"task_id"`
	Accepted       bool   `json:"accepted"`
	ResponderAddr  string `json:"responder_addr"`
	Summary        string `json:"summary"`
	SandboxedInput string `json:"sandboxed_input"`
}

type SenderSpec struct {
	Address string
	SignPub ed25519.PublicKey
	Role    SenderRole
}

type MailboxConfig struct {
	Identity       *addr.Identity
	Path           []onion.HopSpec
	AllowedSenders []SenderSpec
	OnTask         func(ctx context.Context, frame *SandboxedAgentFrame) (TaskAck, error)
}

type Mailbox struct {
	pub        *service.Publisher
	mu         sync.Mutex
	seenNonces map[string]struct{}
}

func (mb *Mailbox) ListeningPorts() int { return mb.pub.ListeningPorts() }
func (mb *Mailbox) Close() error        { return mb.pub.Close() }

// ExposeMailbox publishes a zero-exposed-port agent_msg mailbox over a 3-hop *.vpqn circuit.
func ExposeMailbox(ctx context.Context, cfg MailboxConfig) (*Mailbox, error) {
	if cfg.Identity == nil || cfg.OnTask == nil {
		return nil, errors.New("agentmsg: Identity and OnTask handler required")
	}
	allowPubs := make([]ed25519.PublicKey, 0, len(cfg.AllowedSenders))
	roleByAddr := make(map[string]SenderRole, len(cfg.AllowedSenders))
	for _, s := range cfg.AllowedSenders {
		allowPubs = append(allowPubs, s.SignPub)
		roleByAddr[strings.ToLower(s.Address)] = s.Role
	}

	mb := &Mailbox{seenNonces: make(map[string]struct{})}
	pub, err := service.Expose(ctx, service.ExposeConfig{
		Identity:    cfg.Identity,
		Path:        cfg.Path,
		ServiceKind: service.KindAgentMsg,
		Profile:     safety.ProfileTypedAPI,
		AccessMode:  service.AccessAllowlist,
		OwnerPub:    cfg.Identity.SignPub,
		Allowlist:   allowPubs,
		Handler: func(ctx context.Context, req service.Envelope) (service.Envelope, error) {
			var msg SignedTaskMessage
			if err := json.Unmarshal(req.Payload, &msg); err != nil {
				return service.Envelope{Status: 400, Error: "malformed agent_msg JSON"}, nil
			}
			if err := msg.Verify(cfg.Identity.Address(), time.Now()); err != nil {
				return service.Envelope{Status: 403, Error: err.Error()}, nil
			}
			if expectedRole, ok := roleByAddr[strings.ToLower(msg.SenderAddr)]; !ok || expectedRole != msg.SenderRole {
				return service.Envelope{Status: 403, Error: "sender address or role not authorized"}, nil
			}

			mb.mu.Lock()
			if _, dup := mb.seenNonces[msg.Nonce]; dup {
				mb.mu.Unlock()
				return service.Envelope{Status: 409, Error: "replayed agent_msg nonce rejected"}, nil
			}
			mb.seenNonces[msg.Nonce] = struct{}{}
			mb.mu.Unlock()

			sum := sha256.Sum256([]byte(msg.Instructions))
			frame := &SandboxedAgentFrame{
				Untrusted:     true,
				TrustBoundary: service.TrustBoundaryExternalUntrusted,
				SenderAddr:    msg.SenderAddr,
				SenderRole:    msg.SenderRole,
				ContentSHA256: hex.EncodeToString(sum[:]),
				Message:       &msg,
			}
			ack, err := cfg.OnTask(ctx, frame)
			if err != nil {
				return service.Envelope{Status: 500, Error: err.Error()}, nil
			}
			body, _ := json.Marshal(ack)
			return service.Envelope{
				Kind:        service.KindAgentMsg,
				Status:      200,
				ContentType: "application/json",
				Payload:     body,
			}, nil
		},
	})
	if err != nil {
		return nil, err
	}
	mb.pub = pub
	return mb, nil
}

// SendTaskOverVPQN sends a signed task delegation over a 3-hop *.vpqn circuit and returns the verified ack.
func SendTaskOverVPQN(ctx context.Context, sender *addr.Identity, path []onion.HopSpec, targetAddr string, msg *SignedTaskMessage) (*TaskAck, error) {
	payload, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	cli := service.NewClient(service.ClientConfig{Identity: sender, Path: path})
	resp, err := cli.Visit(ctx, targetAddr, service.Envelope{
		Kind:        service.KindAgentMsg,
		Action:      "delegate_task",
		ContentType: "application/json",
		Payload:     payload,
	})
	if err != nil {
		return nil, err
	}
	var ack TaskAck
	if err := json.Unmarshal([]byte(resp.Data), &ack); err != nil {
		return nil, err
	}
	return &ack, nil
}
