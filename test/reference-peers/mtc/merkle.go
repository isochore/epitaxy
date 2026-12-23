// SPDX-License-Identifier: Apache-2.0

// Package mtc implements Merkle Tree Certificates, draft-ietf-plants-merkle-tree-certs-09,
// for the Valence reference CA and its tests: subtrees and their proofs (section 4),
// the issuance log, cosignatures and landmarks (section 5 and 6.4), certificates
// (section 6) and relying party verification (section 7). The log hash is SHA-256,
// the only hash that the draft defines. This is test infrastructure.
package mtc

import (
	"crypto/sha256"
	"errors"
	"math/bits"
	"slices"
)

// HashSize is HASH_SIZE for SHA-256.
const HashSize = sha256.Size

type Hash = [HashSize]byte

func leafHash(entry []byte) Hash {
	return sha256.Sum256(append([]byte{0}, entry...))
}

func nodeHash(l, r []byte) Hash {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l)
	h.Write(r)
	return Hash(h.Sum(nil))
}

// ValidSubtree reports whether [start, end) is a subtree (section 4.1).
func ValidSubtree(start, end uint64) bool {
	if start > end {
		return false
	}
	size := end - start
	if size > 1<<63 {
		return start == 0
	}
	return start&(bitCeil(size)-1) == 0
}

func bitCeil(n uint64) uint64 {
	if n <= 1 {
		return 1
	}
	return 1 << bits.Len64(n-1)
}

// split returns the largest power of two smaller than n, for n > 1.
func split(n uint64) uint64 { return 1 << (bits.Len64(n-1) - 1) }

// Tree holds the leaf hashes of a log. Leaves never change, so every computed
// range hash is cached.
type Tree struct {
	leaves []Hash
	cache  map[Subtree]Hash
}

// Append adds an entry and returns its index.
func (t *Tree) Append(entry []byte) uint64 {
	t.leaves = append(t.leaves, leafHash(entry))
	return uint64(len(t.leaves) - 1)
}

func (t *Tree) Size() uint64 { return uint64(len(t.leaves)) }

// Hash returns MTH(D[start:end]) (RFC 9162 section 2.1.1).
func (t *Tree) Hash(start, end uint64) Hash {
	switch end - start {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return t.leaves[start]
	}
	if h, ok := t.cache[Subtree{start, end}]; ok {
		return h
	}
	k := split(end - start)
	l, r := t.Hash(start, start+k), t.Hash(start+k, end)
	h := nodeHash(l[:], r[:])
	if t.cache == nil {
		t.cache = map[Subtree]Hash{}
	}
	t.cache[Subtree{start, end}] = h
	return h
}

// InclusionProof returns the subtree inclusion proof of entry index in [start, end)
// (section 4.3), which is PATH(index - start, D[start:end]) of RFC 9162.
func (t *Tree) InclusionProof(start, end, index uint64) []Hash {
	if end-start <= 1 {
		return nil
	}
	k := split(end - start)
	if index < start+k {
		return append(t.InclusionProof(start, start+k, index), t.Hash(start+k, end))
	}
	return append(t.InclusionProof(start+k, end, index), t.Hash(start, start+k))
}

// EvaluateInclusionProof computes the expected subtree hash from a concatenated
// proof (section 4.3.2).
func EvaluateInclusionProof(proof []byte, index uint64, entry Hash, start, end uint64) (Hash, error) {
	fail := errors.New("mtc: invalid inclusion proof")
	if !ValidSubtree(start, end) || index < start || index >= end || len(proof)%HashSize != 0 {
		return Hash{}, fail
	}
	fn, sn := index-start, end-start-1
	r := entry
	for p := range slices.Chunk(proof, HashSize) {
		if sn == 0 {
			return Hash{}, fail
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r[:])
			for fn&1 == 0 {
				fn, sn = fn>>1, sn>>1
			}
		} else {
			r = nodeHash(r[:], p)
		}
		fn, sn = fn>>1, sn>>1
	}
	if sn != 0 {
		return Hash{}, fail
	}
	return r, nil
}

// ConsistencyProof returns SUBTREE_PROOF(start, end, D_n) (section 4.4.1).
func (t *Tree) ConsistencyProof(start, end, n uint64) []Hash {
	if start == end {
		return nil
	}
	return t.subproof(start, end, 0, n, true)
}

// subproof is SUBTREE_SUBPROOF on the list D[lo:hi]. start and end are absolute indices.
func (t *Tree) subproof(start, end, lo, hi uint64, b bool) []Hash {
	if start == lo && end == hi {
		if b {
			return nil
		}
		return []Hash{t.Hash(lo, hi)}
	}
	mid := lo + split(hi-lo)
	switch {
	case end <= mid:
		return append(t.subproof(start, end, lo, mid, b), t.Hash(mid, hi))
	case mid <= start:
		return append(t.subproof(start, end, mid, hi, b), t.Hash(lo, mid))
	default:
		return append(t.subproof(mid, end, mid, hi, false), t.Hash(lo, mid))
	}
}

// VerifyConsistencyProof checks that subtree [start, end) with hash node is
// consistent with the tree of size n and hash root (section 4.4.3).
func VerifyConsistencyProof(n, start, end uint64, proof []byte, node, root Hash) error {
	fail := errors.New("mtc: invalid subtree consistency proof")
	if !ValidSubtree(start, end) || end > n || len(proof)%HashSize != 0 {
		return fail
	}
	if start == end {
		if len(proof) != 0 || node != sha256.Sum256(nil) {
			return fail
		}
		return nil
	}
	fn, sn, tn := start, end-1, n-1
	if sn == tn {
		for fn != sn {
			fn, sn, tn = fn>>1, sn>>1, tn>>1
		}
	} else {
		for fn != sn && sn&1 == 1 {
			fn, sn, tn = fn>>1, sn>>1, tn>>1
		}
	}
	var fr, sr Hash
	if fn == sn {
		fr, sr = node, node
	} else {
		if len(proof) == 0 {
			return fail
		}
		fr, sr = Hash(proof[:HashSize]), Hash(proof[:HashSize])
		proof = proof[HashSize:]
	}
	for c := range slices.Chunk(proof, HashSize) {
		if tn == 0 {
			return fail
		}
		if sn&1 == 1 || sn == tn {
			if fn < sn {
				fr = nodeHash(c, fr[:])
			}
			sr = nodeHash(c, sr[:])
			for sn&1 == 0 {
				fn, sn, tn = fn>>1, sn>>1, tn>>1
			}
		} else {
			sr = nodeHash(sr[:], c)
		}
		fn, sn, tn = fn>>1, sn>>1, tn>>1
	}
	if tn != 0 || fr != node || sr != root {
		return fail
	}
	return nil
}

// Subtree is a half-open interval [Start, End) of a log.
type Subtree struct{ Start, End uint64 }

// CoveringSubtrees selects the two subtrees that cover [start, end) (section 4.5.1).
func CoveringSubtrees(start, end uint64) (left, right Subtree) {
	if end-start <= 1 {
		return Subtree{start, end}, Subtree{end, end}
	}
	last := end - 1
	s := bits.Len64(start^last) - 1
	mask := uint64(1)<<s - 1
	mid := last &^ mask
	leftSplit := bits.Len64(^start & mask)
	leftStart := start &^ (uint64(1)<<leftSplit - 1)
	return Subtree{leftStart, mid}, Subtree{mid, end}
}

func flatten(hs []Hash) []byte {
	out := make([]byte, 0, len(hs)*HashSize)
	for _, h := range hs {
		out = append(out, h[:]...)
	}
	return out
}
