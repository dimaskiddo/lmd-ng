package clamav

import (
	"context"
	"math"

	"github.com/dimaskiddo/lmd-ng/pkg/bytepattern"
)

// AtomIndex finds which patterns can possibly occur in a buffer, so the ones
// that cannot are never run against it. Every pattern is filed under the
// rarest 3-byte literal it must contain; one pass over the buffer then names
// the patterns whose literal is present. A pattern without such a literal is
// always a candidate.
type AtomIndex struct {
	n      int
	pre    [1 << 18]uint64 // bit per possible 3-byte literal that some pattern uses
	ids    map[uint32]int32
	sigs   [][]int32 // per literal: the patterns filed under it
	always []int32
}

// Candidates is the set of patterns an AtomIndex could not rule out.
type Candidates []uint64

// Has reports whether pattern i may occur in the buffer.
func (c Candidates) Has(i int) bool { return c[i>>6]&(1<<(i&63)) != 0 }

// atomOf picks the 3-byte window of the runs with the cheapest bytes: rare
// bytes make few false candidates.
func atomOf(runs [][]byte) (key uint32, ok bool) {
	best := math.MaxInt

	for _, lit := range runs {
		for i := 0; i+3 <= len(lit); i++ {
			cost := bytepattern.ByteCost(lit[i]) + bytepattern.ByteCost(lit[i+1]) + bytepattern.ByteCost(lit[i+2])
			if cost < best {
				best, ok = cost, true
				key = uint32(lit[i])<<16 | uint32(lit[i+1])<<8 | uint32(lit[i+2])
			}
		}
	}

	return key, ok
}

// NewAtomIndex builds an index over len(runs) patterns. runs[i] are the byte
// runs pattern i must contain, in any order and of any length.
func NewAtomIndex(runs [][][]byte) *AtomIndex {
	x := &AtomIndex{n: len(runs), ids: map[uint32]int32{}}

	for n, r := range runs {
		key, ok := atomOf(r)
		if !ok {
			x.always = append(x.always, int32(n))
			continue
		}

		id, seen := x.ids[key]
		if !seen {
			id = int32(len(x.sigs))
			x.ids[key] = id
			x.sigs = append(x.sigs, nil)
			x.pre[key>>6] |= 1 << (key & 63)
		}

		x.sigs[id] = append(x.sigs[id], int32(n))
	}

	return x
}

// Candidates returns the patterns whose literal occurs in content, and those
// that have none. A pattern outside the set cannot match, because a match
// contains its literal.
func (x *AtomIndex) Candidates(ctx context.Context, content []byte) Candidates {
	cand := make(Candidates, (x.n+63)/64)
	seen := make([]uint64, (len(x.sigs)+63)/64)

	for _, s := range x.always {
		cand[s>>6] |= 1 << (s & 63)
	}

	for i := 0; i+3 <= len(content); i++ {
		if i&0xFFFF == 0 && ctx.Err() != nil {
			break
		}

		k := uint32(content[i])<<16 | uint32(content[i+1])<<8 | uint32(content[i+2])
		if x.pre[k>>6]&(1<<(k&63)) == 0 {
			continue
		}

		id := x.ids[k]
		if seen[id>>6]&(1<<(id&63)) != 0 {
			continue
		}

		seen[id>>6] |= 1 << (id & 63)

		for _, s := range x.sigs[id] {
			cand[s>>6] |= 1 << (s & 63)
		}
	}

	return cand
}
