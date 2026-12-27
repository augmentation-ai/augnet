package swarm

import (
	"encoding/binary"
	"math/bits"
)

// Pure-Go BLAKE3-256 reference implementation (zero external dependencies),
// byte-for-byte compatible with vpqn-ledger's Rust blake3 crate.

const (
	blake3BlockLen = 64
	blake3ChunkLen = 1024

	b3FlagChunkStart uint32 = 1 << 0
	b3FlagChunkEnd   uint32 = 1 << 1
	b3FlagParent     uint32 = 1 << 2
	b3FlagRoot       uint32 = 1 << 3
)

var b3IV = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var b3MsgPermutation = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

func b3G(s *[16]uint32, a, b, c, d int, mx, my uint32) {
	s[a] = s[a] + s[b] + mx
	s[d] = bits.RotateLeft32(s[d]^s[a], -16)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -12)
	s[a] = s[a] + s[b] + my
	s[d] = bits.RotateLeft32(s[d]^s[a], -8)
	s[c] = s[c] + s[d]
	s[b] = bits.RotateLeft32(s[b]^s[c], -7)
}

func b3Round(s *[16]uint32, m *[16]uint32) {
	// Mix the columns.
	b3G(s, 0, 4, 8, 12, m[0], m[1])
	b3G(s, 1, 5, 9, 13, m[2], m[3])
	b3G(s, 2, 6, 10, 14, m[4], m[5])
	b3G(s, 3, 7, 11, 15, m[6], m[7])
	// Mix the diagonals.
	b3G(s, 0, 5, 10, 15, m[8], m[9])
	b3G(s, 1, 6, 11, 12, m[10], m[11])
	b3G(s, 2, 7, 8, 13, m[12], m[13])
	b3G(s, 3, 4, 9, 14, m[14], m[15])
}

func b3Permute(m *[16]uint32) {
	var permuted [16]uint32
	for i := 0; i < 16; i++ {
		permuted[i] = m[b3MsgPermutation[i]]
	}
	*m = permuted
}

func b3Compress(cv [8]uint32, blockWords [16]uint32, counter uint64, blockLen uint32, flags uint32) [16]uint32 {
	s := [16]uint32{
		cv[0], cv[1], cv[2], cv[3],
		cv[4], cv[5], cv[6], cv[7],
		b3IV[0], b3IV[1], b3IV[2], b3IV[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}
	m := blockWords
	b3Round(&s, &m) // round 1
	b3Permute(&m)
	b3Round(&s, &m) // round 2
	b3Permute(&m)
	b3Round(&s, &m) // round 3
	b3Permute(&m)
	b3Round(&s, &m) // round 4
	b3Permute(&m)
	b3Round(&s, &m) // round 5
	b3Permute(&m)
	b3Round(&s, &m) // round 6
	b3Permute(&m)
	b3Round(&s, &m) // round 7

	for i := 0; i < 8; i++ {
		s[i] ^= s[i+8]
		s[i+8] ^= cv[i]
	}
	return s
}

func b3WordsFromBytes(b []byte) [16]uint32 {
	var words [16]uint32
	for i := 0; i < 16; i++ {
		words[i] = binary.LittleEndian.Uint32(b[i*4 : i*4+4])
	}
	return words
}

func b3First8(s [16]uint32) [8]uint32 {
	var out [8]uint32
	copy(out[:], s[:8])
	return out
}

type b3Output struct {
	inputCV    [8]uint32
	blockWords [16]uint32
	counter    uint64
	blockLen   uint32
	flags      uint32
}

func (o b3Output) chainingValue() [8]uint32 {
	return b3First8(b3Compress(o.inputCV, o.blockWords, o.counter, o.blockLen, o.flags))
}

func (o b3Output) root256() [32]byte {
	words := b3Compress(o.inputCV, o.blockWords, 0, o.blockLen, o.flags|b3FlagRoot)
	var out [32]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], words[i])
	}
	return out
}

type b3ChunkState struct {
	cv               [8]uint32
	chunkCounter     uint64
	buf              [blake3BlockLen]byte
	bufLen           int
	blocksCompressed uint8
	flags            uint32
}

func newB3ChunkState(key [8]uint32, chunkCounter uint64, flags uint32) b3ChunkState {
	return b3ChunkState{
		cv:           key,
		chunkCounter: chunkCounter,
		flags:        flags,
	}
}

func (cs *b3ChunkState) len() int {
	return blake3BlockLen*int(cs.blocksCompressed) + cs.bufLen
}

func (cs *b3ChunkState) startFlag() uint32 {
	if cs.blocksCompressed == 0 {
		return b3FlagChunkStart
	}
	return 0
}

func (cs *b3ChunkState) update(input []byte) {
	for len(input) > 0 {
		if cs.bufLen == blake3BlockLen {
			words := b3WordsFromBytes(cs.buf[:])
			cs.cv = b3First8(b3Compress(cs.cv, words, cs.chunkCounter, blake3BlockLen, cs.flags|cs.startFlag()))
			cs.blocksCompressed++
			cs.buf = [blake3BlockLen]byte{}
			cs.bufLen = 0
		}
		want := blake3BlockLen - cs.bufLen
		if want > len(input) {
			want = len(input)
		}
		copy(cs.buf[cs.bufLen:cs.bufLen+want], input[:want])
		cs.bufLen += want
		input = input[want:]
	}
}

func (cs *b3ChunkState) output() b3Output {
	var block [blake3BlockLen]byte
	copy(block[:], cs.buf[:cs.bufLen])
	return b3Output{
		inputCV:    cs.cv,
		blockWords: b3WordsFromBytes(block[:]),
		counter:    cs.chunkCounter,
		blockLen:   uint32(cs.bufLen),
		flags:      cs.flags | cs.startFlag() | b3FlagChunkEnd,
	}
}

func b3ParentOutput(leftCV, rightCV [8]uint32, key [8]uint32, flags uint32) b3Output {
	var blockWords [16]uint32
	copy(blockWords[:8], leftCV[:])
	copy(blockWords[8:], rightCV[:])
	return b3Output{
		inputCV:    key,
		blockWords: blockWords,
		counter:    0,
		blockLen:   blake3BlockLen,
		flags:      b3FlagParent | flags,
	}
}

func b3ParentCV(leftCV, rightCV [8]uint32, key [8]uint32, flags uint32) [8]uint32 {
	return b3ParentOutput(leftCV, rightCV, key, flags).chainingValue()
}

// SumBLAKE3 computes the standard 256-bit BLAKE3 digest of data.
func SumBLAKE3(data []byte) [32]byte {
	key := b3IV
	chunk := newB3ChunkState(key, 0, 0)
	var cvStack [54][8]uint32
	stackLen := 0

	pushStack := func(cv [8]uint32) {
		cvStack[stackLen] = cv
		stackLen++
	}
	popStack := func() [8]uint32 {
		stackLen--
		return cvStack[stackLen]
	}
	addChunkCV := func(newCV [8]uint32, totalChunks uint64) {
		for totalChunks&1 == 0 {
			newCV = b3ParentCV(popStack(), newCV, key, 0)
			totalChunks >>= 1
		}
		pushStack(newCV)
	}

	input := data
	for len(input) > 0 {
		if chunk.len() == blake3ChunkLen {
			chunkCV := chunk.output().chainingValue()
			totalChunks := chunk.chunkCounter + 1
			addChunkCV(chunkCV, totalChunks)
			chunk = newB3ChunkState(key, totalChunks, 0)
		}
		want := blake3ChunkLen - chunk.len()
		if want > len(input) {
			want = len(input)
		}
		chunk.update(input[:want])
		input = input[want:]
	}

	out := chunk.output()
	for stackLen > 0 {
		out = b3ParentOutput(popStack(), out.chainingValue(), key, 0)
	}
	return out.root256()
}
