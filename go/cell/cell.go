// Package cell implements fixed-size padded onion wire cells for traffic-analysis
// masking across QuantNet relay hops. Every cell on the wire is strictly CellSize
// (4096) bytes regardless of payload length, padded with CSPRNG bytes.
package cell

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// CellSize is the exact constant byte length of every cell on the wire.
	// 4096 bytes fits a full Hybrid X25519 + ML-KEM-768 handshake payload in one cell.
	CellSize    = 4096
	HeaderSize  = 5 // 4-byte link-local CircuitID + 1-byte Cmd
	MaxBodySize = CellSize - HeaderSize
)

// Cmd identifies the link-level cell command.
type Cmd uint8

const (
	CmdPadding   Cmd = 0x00 // cover-traffic dummy cell, silently discarded
	CmdCreatePQ  Cmd = 0x01 // client -> hop hybrid X25519+ML-KEM-768 circuit create
	CmdCreatedPQ Cmd = 0x02 // hop -> client hybrid handshake confirmation
	CmdRelay     Cmd = 0x03 // onion-layered encrypted relay cell
	CmdDestroy   Cmd = 0x04 // circuit teardown
)

// Cell is a fixed-size QuantNet onion cell.
type Cell struct {
	CircuitID uint32
	Cmd       Cmd
	Body      [MaxBodySize]byte
}

// New constructs a fixed-size cell with payload at the start of Body and
// cryptographically random padding filling every remaining byte.
func New(circuitID uint32, cmd Cmd, payload []byte) (*Cell, error) {
	if len(payload) > MaxBodySize {
		return nil, fmt.Errorf("cell: payload length %d exceeds max %d", len(payload), MaxBodySize)
	}
	c := &Cell{CircuitID: circuitID, Cmd: cmd}
	copy(c.Body[:], payload)
	if len(payload) < MaxBodySize {
		if _, err := rand.Read(c.Body[len(payload):]); err != nil {
			return nil, fmt.Errorf("cell: pad random: %w", err)
		}
	}
	return c, nil
}

// NewPadding constructs a cover-traffic padding cell filled with random bytes.
func NewPadding(circuitID uint32) (*Cell, error) {
	return New(circuitID, CmdPadding, nil)
}

// Encode serializes c into an exact CellSize-byte wire frame.
func (c *Cell) Encode() [CellSize]byte {
	var raw [CellSize]byte
	binary.BigEndian.PutUint32(raw[0:4], c.CircuitID)
	raw[4] = byte(c.Cmd)
	copy(raw[5:], c.Body[:])
	return raw
}

// Decode parses an exact CellSize-byte wire frame into a Cell.
func Decode(raw []byte) (*Cell, error) {
	if len(raw) != CellSize {
		return nil, fmt.Errorf("cell: wire frame length %d, want %d", len(raw), CellSize)
	}
	c := &Cell{
		CircuitID: binary.BigEndian.Uint32(raw[0:4]),
		Cmd:       Cmd(raw[4]),
	}
	copy(c.Body[:], raw[5:])
	return c, nil
}

// WriteCell writes an exact CellSize-byte cell to w.
func WriteCell(w io.Writer, c *Cell) error {
	if c == nil {
		return errors.New("cell: nil cell")
	}
	raw := c.Encode()
	n, err := w.Write(raw[:])
	if err != nil {
		return err
	}
	if n != CellSize {
		return io.ErrShortWrite
	}
	return nil
}

// ReadCell reads an exact CellSize-byte cell from r.
func ReadCell(r io.Reader) (*Cell, error) {
	var raw [CellSize]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return nil, err
	}
	return Decode(raw[:])
}
