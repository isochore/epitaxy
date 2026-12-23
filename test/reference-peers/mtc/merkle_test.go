// SPDX-License-Identifier: Apache-2.0

package mtc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
)

// testTree is D_n with d[i] = byte(i), the input of Appendix C.1.
func testTree(n int) *Tree {
	t := &Tree{}
	for i := range n {
		t.Append([]byte{byte(i)})
	}
	return t
}

func accumulate(t *testing.T, name, want string, each func(add func(string))) {
	t.Helper()
	h := sha256.New()
	each(func(s string) { h.Write([]byte(s)) })
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		t.Errorf("%s: accumulated hash %s, want %s", name, got, want)
	}
}

func hexes(hs []Hash) string {
	s := ""
	for _, h := range hs {
		s += " " + hex.EncodeToString(h[:])
	}
	return s
}

// Appendix C.1.1 and C.1.2, with the evaluation checks that C.1.2 describes.
func TestSubtreeHashesAndInclusionProofs(t *testing.T) {
	tree := testTree(130)
	accumulate(t, "C.1.1", "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81", func(add func(string)) {
		for end := uint64(0); end <= 130; end++ {
			for start := uint64(0); start <= end; start++ {
				if ValidSubtree(start, end) {
					h := tree.Hash(start, end)
					add(fmt.Sprintf("[%d, %d) %x\n", start, end, h))
				}
			}
		}
	})
	extra := sha256.Sum256([]byte("extra"))
	accumulate(t, "C.1.2", "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f", func(add func(string)) {
		for end := uint64(0); end <= 130; end++ {
			for start := uint64(0); start <= end; start++ {
				if !ValidSubtree(start, end) {
					continue
				}
				want := tree.Hash(start, end)
				for index := start; index < end; index++ {
					proof := tree.InclusionProof(start, end, index)
					add(fmt.Sprintf("%d [%d, %d)%s\n", index, start, end, hexes(proof)))
					flat := flatten(proof)
					if got, err := EvaluateInclusionProof(flat, index, tree.leaves[index], start, end); err != nil || got != want {
						t.Fatalf("%d [%d, %d): evaluation = %x, %v", index, start, end, got, err)
					}
					bad := [][]byte{append(flat, 0), append(flat, extra[:]...)}
					if len(flat) > 0 {
						bad = append(bad, flat[:len(flat)-1], flat[:len(flat)-HashSize])
					}
					for _, b := range bad {
						if _, err := EvaluateInclusionProof(b, index, tree.leaves[index], start, end); err == nil {
							t.Fatalf("%d [%d, %d): a proof of %d bytes evaluated", index, start, end, len(b))
						}
					}
				}
			}
		}
	})
}

// Appendix C.1.3, with the verification checks that C.1.3 describes.
func TestSubtreeConsistencyProofs(t *testing.T) {
	tree := testTree(130)
	extra := sha256.Sum256([]byte("extra"))
	flip := func(h Hash) Hash { h[0] ^= 1; return h }
	accumulate(t, "C.1.3", "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74", func(add func(string)) {
		for n := uint64(0); n <= 130; n++ {
			root := tree.Hash(0, n)
			for end := uint64(0); end <= n; end++ {
				for start := uint64(0); start <= end; start++ {
					if !ValidSubtree(start, end) {
						continue
					}
					proof := tree.ConsistencyProof(start, end, n)
					add(fmt.Sprintf("[%d, %d) %d%s\n", start, end, n, hexes(proof)))
					node, flat := tree.Hash(start, end), flatten(proof)
					if err := VerifyConsistencyProof(n, start, end, flat, node, root); err != nil {
						t.Fatalf("[%d, %d) %d: %v", start, end, n, err)
					}
					bad := [][]byte{append(flat, 0), append(flat, extra[:]...)}
					if len(flat) > 0 {
						bad = append(bad, flat[:len(flat)-1], flat[:len(flat)-HashSize])
					}
					for _, b := range bad {
						if VerifyConsistencyProof(n, start, end, b, node, root) == nil {
							t.Fatalf("[%d, %d) %d: a proof of %d bytes verified", start, end, n, len(b))
						}
					}
					if VerifyConsistencyProof(n, start, end, flat, flip(node), root) == nil {
						t.Fatalf("[%d, %d) %d: a changed subtree hash verified", start, end, n)
					}
					if start != end && VerifyConsistencyProof(n, start, end, flat, node, flip(root)) == nil {
						t.Fatalf("[%d, %d) %d: a changed tree hash verified", start, end, n)
					}
				}
			}
		}
	})
}

// Appendix C.1.4 and C.2.4.
func TestCoveringSubtrees(t *testing.T) {
	accumulate(t, "C.1.4", "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0", func(add func(string)) {
		for end := uint64(0); end <= 130; end++ {
			for start := uint64(0); start <= end; start++ {
				l, r := CoveringSubtrees(start, end)
				add(fmt.Sprintf("[%d, %d) [%d, %d)\n", l.Start, l.End, r.Start, r.End))
			}
		}
	})
	for _, tc := range [][6]uint64{
		{0x0, 0x800000000000, 0x0, 0x400000000000, 0x400000000000, 0x800000000000},
		{0x500000000000, 0xd00000000000, 0x400000000000, 0x800000000000, 0x800000000000, 0xd00000000000},
		{0x7fffffffffff, 0x800000000001, 0x7fffffffffff, 0x800000000000, 0x800000000000, 0x800000000001},
		{0xfffffffffffe, 0xffffffffffff, 0xfffffffffffe, 0xffffffffffff, 0xffffffffffff, 0xffffffffffff},
		{0xffffffffffff, 0xffffffffffff, 0xffffffffffff, 0xffffffffffff, 0xffffffffffff, 0xffffffffffff},
		{0x0, 0x4000000000000000, 0x0, 0x2000000000000000, 0x2000000000000000, 0x4000000000000000},
		{0x2800000000000000, 0x6800000000000000, 0x2000000000000000, 0x4000000000000000, 0x4000000000000000, 0x6800000000000000},
		{0x3fffffffffffffff, 0x4000000000000001, 0x3fffffffffffffff, 0x4000000000000000, 0x4000000000000000, 0x4000000000000001},
		{0x7ffffffffffffffe, 0x7fffffffffffffff, 0x7ffffffffffffffe, 0x7fffffffffffffff, 0x7fffffffffffffff, 0x7fffffffffffffff},
		{0x0, 0x8000000000000000, 0x0, 0x4000000000000000, 0x4000000000000000, 0x8000000000000000},
		{0x5000000000000000, 0xd000000000000000, 0x4000000000000000, 0x8000000000000000, 0x8000000000000000, 0xd000000000000000},
		{0x7fffffffffffffff, 0x8000000000000001, 0x7fffffffffffffff, 0x8000000000000000, 0x8000000000000000, 0x8000000000000001},
	} {
		l, r := CoveringSubtrees(tc[0], tc[1])
		if (l != Subtree{tc[2], tc[3]}) || (r != Subtree{tc[4], tc[5]}) {
			t.Errorf("[%#x, %#x) = %#x %#x", tc[0], tc[1], l, r)
		}
	}
}

// Appendix C.2.1.
func TestLargeSubtreeValidity(t *testing.T) {
	for _, end := range []uint64{1<<47 + 1, 1<<48 - 1, 1<<62 + 1, 1<<63 - 1, 1<<63 + 1, 1<<64 - 1} {
		if !ValidSubtree(0, end) {
			t.Errorf("[0, %#x) is not valid", end)
		}
	}
	for _, s := range [][2]uint64{{1 << 46, 1<<47 + 1}, {1 << 46, 1<<48 - 1}, {1 << 61, 1<<62 + 1}, {1 << 61, 1<<63 - 1}, {1 << 62, 1<<63 + 1}, {1 << 62, 1<<64 - 1}} {
		if ValidSubtree(s[0], s[1]) {
			t.Errorf("[%#x, %#x) is valid", s[0], s[1])
		}
	}
}
