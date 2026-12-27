package cell

import (
	"bytes"
	"testing"
)

func TestFixedSizeCellEncodeDecodeAndConstantWireSize(t *testing.T) {
	var buf bytes.Buffer
	small, err := New(42, CmdRelay, []byte("hi"))
	if err != nil {
		t.Fatalf("New small: %v", err)
	}
	bigPayload := bytes.Repeat([]byte("A"), MaxBodySize-10)
	big, err := New(99, CmdCreatePQ, bigPayload)
	if err != nil {
		t.Fatalf("New big: %v", err)
	}
	pad, err := NewPadding(42)
	if err != nil {
		t.Fatalf("NewPadding: %v", err)
	}

	if err := WriteCell(&buf, small); err != nil {
		t.Fatalf("WriteCell small: %v", err)
	}
	if buf.Len() != CellSize {
		t.Fatalf("wire size after 1 cell = %d, want %d", buf.Len(), CellSize)
	}
	if err := WriteCell(&buf, big); err != nil {
		t.Fatalf("WriteCell big: %v", err)
	}
	if buf.Len() != 2*CellSize {
		t.Fatalf("wire size after 2 cells = %d, want %d", buf.Len(), 2*CellSize)
	}
	if err := WriteCell(&buf, pad); err != nil {
		t.Fatalf("WriteCell pad: %v", err)
	}
	if buf.Len() != 3*CellSize {
		t.Fatalf("wire size after 3 cells = %d, want %d", buf.Len(), 3*CellSize)
	}

	got1, err := ReadCell(&buf)
	if err != nil {
		t.Fatalf("ReadCell 1: %v", err)
	}
	if got1.CircuitID != 42 || got1.Cmd != CmdRelay || !bytes.HasPrefix(got1.Body[:], []byte("hi")) {
		t.Fatalf("got1 mismatch: cid=%d cmd=%d", got1.CircuitID, got1.Cmd)
	}

	got2, err := ReadCell(&buf)
	if err != nil {
		t.Fatalf("ReadCell 2: %v", err)
	}
	if got2.CircuitID != 99 || got2.Cmd != CmdCreatePQ || !bytes.HasPrefix(got2.Body[:], bigPayload) {
		t.Fatalf("got2 mismatch: cid=%d cmd=%d", got2.CircuitID, got2.Cmd)
	}

	got3, err := ReadCell(&buf)
	if err != nil {
		t.Fatalf("ReadCell 3: %v", err)
	}
	if got3.CircuitID != 42 || got3.Cmd != CmdPadding {
		t.Fatalf("got3 mismatch: cid=%d cmd=%d", got3.CircuitID, got3.Cmd)
	}

	// Two padding cells MUST have random bodies (not all zeros, not identical).
	pad2, err := NewPadding(42)
	if err != nil {
		t.Fatalf("NewPadding 2: %v", err)
	}
	if bytes.Equal(pad.Body[:], pad2.Body[:]) {
		t.Fatalf("two padding cells had identical bodies")
	}
}

func TestCellRejectsOversizedPayload(t *testing.T) {
	tooBig := make([]byte, MaxBodySize+1)
	if _, err := New(1, CmdRelay, tooBig); err == nil {
		t.Fatalf("expected error for oversized cell payload")
	}
}
