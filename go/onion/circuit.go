package onion

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/augmentation-ai/augnet/cell"
	"github.com/augmentation-ai/augnet/pq"
)

// Circuit is a client-side (or zero-port service-side) multi-hop post-quantum onion circuit.
// Every hop is established telescopically using Hybrid X25519+ML-KEM-768 inside PQ TLS 1.3.
type Circuit struct {
	entryConn *tls.Conn
	circuitID uint32
	hops      []*HopCrypto
	hopSpecs  []HopSpec

	writeMu sync.Mutex
	mu      sync.Mutex
	closed  bool
	streams map[uint16]*SplicedStream

	ctrlCh    chan *RelayMessage
	acceptCh  chan *SplicedStream
	doneCh    chan struct{}
	closeOnce sync.Once
}

// Hops returns the number of hops in this circuit.
func (c *Circuit) Hops() int { return len(c.hops) }

// BuildCircuit constructs a telescoping multi-hop PQ onion circuit across path (typically 3 hops:
// Entry -> Middle -> Rendezvous). Each hop gets an independent Hybrid X25519+ML-KEM-768 key.
func BuildCircuit(ctx context.Context, path []HopSpec) (*Circuit, error) {
	if len(path) < 1 {
		return nil, errors.New("onion: circuit path must have at least 1 hop")
	}

	// Dial Entry relay strictly over PQ TLS 1.3 (X25519MLKEM768) with certificate pin.
	dialer := &tls.Dialer{Config: pq.ClientConfig(pq.PQRequire, path[0].CertPin)}
	rawConn, err := dialer.DialContext(ctx, "tcp", path[0].Addr)
	if err != nil {
		return nil, fmt.Errorf("onion: dial entry relay %s: %w", path[0].Name, err)
	}
	tc := rawConn.(*tls.Conn)
	if !pq.IsPQ(tc.ConnectionState()) {
		tc.Close()
		return nil, errors.New("onion: entry relay did not negotiate X25519MLKEM768")
	}

	var cidBuf [4]byte
	_, _ = rand.Read(cidBuf[:])
	cid := binary.BigEndian.Uint32(cidBuf[:])
	if cid == 0 {
		cid = 1
	}

	// Hop 0: direct CmdCreatePQ with Entry relay using Hybrid X25519+ML-KEM-768.
	ct0, shared0, err := pq.HybridEncapsulate(path[0].KEMPub, []byte("quantnet-hop-create-v1:"+path[0].Address))
	if err != nil {
		tc.Close()
		return nil, fmt.Errorf("onion: hop 0 hybrid kem: %w", err)
	}
	createPayload := make([]byte, 2+len(ct0))
	binary.BigEndian.PutUint16(createPayload[0:2], uint16(len(ct0)))
	copy(createPayload[2:], ct0)

	createCell, err := cell.New(cid, cell.CmdCreatePQ, createPayload)
	if err != nil {
		tc.Close()
		return nil, err
	}
	if err := cell.WriteCell(tc, createCell); err != nil {
		tc.Close()
		return nil, fmt.Errorf("onion: write hop 0 create: %w", err)
	}
	createdCell, err := cell.ReadCell(tc)
	if err != nil {
		tc.Close()
		return nil, fmt.Errorf("onion: read hop 0 created: %w", err)
	}
	if createdCell.Cmd != cell.CmdCreatedPQ || createdCell.CircuitID != cid {
		tc.Close()
		return nil, errors.New("onion: unexpected reply to hop 0 create")
	}
	wantTag0 := KeyConfirmTag(shared0, path[0].Address)
	if !bytes.Equal(createdCell.Body[:32], wantTag0) {
		tc.Close()
		return nil, errors.New("onion: hop 0 key confirmation failed")
	}
	hc0, err := NewHopCrypto(shared0)
	if err != nil {
		tc.Close()
		return nil, err
	}

	c := &Circuit{
		entryConn: tc,
		circuitID: cid,
		hops:      []*HopCrypto{hc0},
		hopSpecs:  []HopSpec{path[0]},
		streams:   make(map[uint16]*SplicedStream),
		ctrlCh:    make(chan *RelayMessage, 16),
		acceptCh:  make(chan *SplicedStream, 16),
		doneCh:    make(chan struct{}),
	}

	// Telescopically extend through remaining hops (Middle, Rendezvous, ...).
	for i := 1; i < len(path); i++ {
		next := path[i]
		ct, shared, err := pq.HybridEncapsulate(next.KEMPub, []byte("quantnet-hop-create-v1:"+next.Address))
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("onion: hop %d hybrid kem: %w", i, err)
		}
		extBytes, _ := json.Marshal(extendPQPayload{
			NextAddr:      next.Addr,
			NextCertPin:   next.CertPin,
			KEMCiphertext: ct,
		})
		if err := c.sendRelayToHop(len(c.hops)-1, RelayExtendPQ, 0, extBytes); err != nil {
			c.Close()
			return nil, fmt.Errorf("onion: send extend to hop %d: %w", i-1, err)
		}
		reply, err := c.readNextRelaySync()
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("onion: read extended for hop %d: %w", i, err)
		}
		if reply.Cmd == RelayError {
			c.Close()
			return nil, fmt.Errorf("onion: hop %d extend refused: %s", i, string(reply.Payload))
		}
		if reply.Cmd != RelayExtendedPQ || len(reply.Payload) != 32 {
			c.Close()
			return nil, fmt.Errorf("onion: unexpected extended reply cmd=%v len=%d", reply.Cmd, len(reply.Payload))
		}
		wantTag := KeyConfirmTag(shared, next.Address)
		if !bytes.Equal(reply.Payload, wantTag) {
			c.Close()
			return nil, fmt.Errorf("onion: hop %d key confirmation failed", i)
		}
		hc, err := NewHopCrypto(shared)
		if err != nil {
			c.Close()
			return nil, err
		}
		c.hops = append(c.hops, hc)
		c.hopSpecs = append(c.hopSpecs, next)
	}

	go c.readLoop()
	return c, nil
}

// SendPadding transmits a fixed-size cover-traffic padding cell across the entry link.
func (c *Circuit) SendPadding() error {
	pad, err := cell.NewPadding(c.circuitID)
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return cell.WriteCell(c.entryConn, pad)
}

func (c *Circuit) sendRelayToHop(targetHop int, cmd RelayCmd, streamID uint16, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	target := c.hops[targetHop]
	body, err := PackRelayPlaintext(cmd, streamID, payload, target.fwdMACKey, target.fwdSeq)
	if err != nil {
		return err
	}
	for i := targetHop; i >= 0; i-- {
		body = c.hops[i].WrapForward(body)
	}
	out := &cell.Cell{CircuitID: c.circuitID, Cmd: cell.CmdRelay, Body: body}
	return cell.WriteCell(c.entryConn, out)
}

func (c *Circuit) peelIncomingRelay(body [cell.MaxBodySize]byte) (*RelayMessage, error) {
	cur := body
	for i := 0; i < len(c.hops); i++ {
		seq := c.hops[i].bwdSeq
		cur = c.hops[i].PeelBackward(cur)
		if msg, ok := TryUnpackRelayPlaintext(cur, c.hops[i].bwdMACKey, seq); ok {
			return msg, nil
		}
	}
	return nil, errors.New("onion: incoming relay cell failed MAC verification at all hops")
}

func (c *Circuit) readNextRelaySync() (*RelayMessage, error) {
	for {
		inCell, err := cell.ReadCell(c.entryConn)
		if err != nil {
			return nil, err
		}
		if inCell.Cmd == cell.CmdPadding {
			continue
		}
		if inCell.Cmd == cell.CmdDestroy {
			return nil, errors.New("onion: circuit destroyed by peer")
		}
		if inCell.Cmd == cell.CmdRelay {
			return c.peelIncomingRelay(inCell.Body)
		}
	}
}

func (c *Circuit) readLoop() {
	defer c.markClosed()
	for {
		inCell, err := cell.ReadCell(c.entryConn)
		if err != nil {
			return
		}
		if inCell.Cmd == cell.CmdPadding {
			continue
		}
		if inCell.Cmd == cell.CmdDestroy {
			return
		}
		if inCell.Cmd != cell.CmdRelay {
			continue
		}
		msg, err := c.peelIncomingRelay(inCell.Body)
		if err != nil {
			return
		}
		switch msg.Cmd {
		case RelayRendezvousRegistered, RelayError:
			select {
			case c.ctrlCh <- msg:
			case <-c.doneCh:
				return
			}
		case RelayRendezvousJoined:
			var jp joinedPayload
			if err := json.Unmarshal(msg.Payload, &jp); err != nil {
				continue
			}
			if jp.Descriptor != nil {
				// Client side join response.
				select {
				case c.ctrlCh <- msg:
				case <-c.doneCh:
					return
				}
			} else {
				// Service side incoming client stream!
				st := c.registerStream(jp.StreamID)
				select {
				case c.acceptCh <- st:
				case <-c.doneCh:
					return
				}
			}
		case RelayStreamData:
			c.mu.Lock()
			st := c.streams[msg.StreamID]
			c.mu.Unlock()
			if st != nil {
				st.deliver(msg.Payload)
			}
		case RelayStreamClose:
			c.mu.Lock()
			st := c.streams[msg.StreamID]
			delete(c.streams, msg.StreamID)
			c.mu.Unlock()
			if st != nil {
				st.markClosed()
			}
		}
	}
}

func (c *Circuit) registerStream(streamID uint16) *SplicedStream {
	st := newSplicedStream(
		streamID,
		func(chunk []byte) error {
			return c.sendRelayToHop(len(c.hops)-1, RelayStreamData, streamID, chunk)
		},
		func() error {
			c.mu.Lock()
			delete(c.streams, streamID)
			c.mu.Unlock()
			return c.sendRelayToHop(len(c.hops)-1, RelayStreamClose, streamID, nil)
		},
	)
	c.mu.Lock()
	c.streams[streamID] = st
	c.mu.Unlock()
	return st
}

// RegisterService registers a zero-exposed-port *.vpqn ServiceDescriptor at the circuit's
// final (Rendezvous) hop.
func (c *Circuit) RegisterService(ctx context.Context, desc *ServiceDescriptor) error {
	if err := desc.Verify(); err != nil {
		return err
	}
	b, err := json.Marshal(desc)
	if err != nil {
		return err
	}
	if err := c.sendRelayToHop(len(c.hops)-1, RelayRendezvousRegister, 0, b); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.doneCh:
		return errors.New("onion: circuit closed during service registration")
	case msg := <-c.ctrlCh:
		if msg.Cmd == RelayError {
			return fmt.Errorf("onion: rendezvous rejected registration: %s", string(msg.Payload))
		}
		if msg.Cmd != RelayRendezvousRegistered {
			return fmt.Errorf("onion: unexpected register reply cmd=%v", msg.Cmd)
		}
		return nil
	}
}

// AcceptRendezvousStream waits for a client to join the registered *.vpqn service over this outbound circuit.
func (c *Circuit) AcceptRendezvousStream(ctx context.Context) (*SplicedStream, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.doneCh:
		return nil, errors.New("onion: service circuit closed")
	case st := <-c.acceptCh:
		return st, nil
	}
}

// JoinService connects this 3-hop client circuit to targetAddr (*.vpqn) at the Rendezvous hop.
func (c *Circuit) JoinService(ctx context.Context, targetAddr string) (*SplicedStream, *ServiceDescriptor, error) {
	b, _ := json.Marshal(joinPayload{TargetAddr: targetAddr})
	if err := c.sendRelayToHop(len(c.hops)-1, RelayRendezvousJoin, 0, b); err != nil {
		return nil, nil, err
	}
	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case <-c.doneCh:
		return nil, nil, errors.New("onion: circuit closed during join")
	case msg := <-c.ctrlCh:
		if msg.Cmd == RelayError {
			return nil, nil, fmt.Errorf("onion: rendezvous refused join: %s", string(msg.Payload))
		}
		if msg.Cmd != RelayRendezvousJoined {
			return nil, nil, fmt.Errorf("onion: unexpected join reply cmd=%v", msg.Cmd)
		}
		var jp joinedPayload
		if err := json.Unmarshal(msg.Payload, &jp); err != nil || jp.Descriptor == nil {
			return nil, nil, errors.New("onion: malformed joined payload")
		}
		if err := jp.Descriptor.Verify(); err != nil {
			return nil, nil, fmt.Errorf("onion: returned service descriptor failed self-certifying check: %w", err)
		}
		st := c.registerStream(jp.StreamID)
		return st, jp.Descriptor, nil
	}
}

func (c *Circuit) markClosed() {
	c.closeOnce.Do(func() {
		close(c.doneCh)
		c.mu.Lock()
		c.closed = true
		for _, st := range c.streams {
			st.markClosed()
		}
		c.mu.Unlock()
	})
}

// Close sends CmdDestroy and closes the entry PQ TLS connection.
func (c *Circuit) Close() error {
	c.writeMu.Lock()
	d, _ := cell.New(c.circuitID, cell.CmdDestroy, nil)
	_ = cell.WriteCell(c.entryConn, d)
	c.writeMu.Unlock()
	c.markClosed()
	return c.entryConn.Close()
}
