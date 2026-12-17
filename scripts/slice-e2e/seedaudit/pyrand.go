// SPDX-License-Identifier: PSF-2.0 AND BSD-3-Clause
//
// This file is a Go translation of parts of random.Random from CPython 3.12.0: the MT19937
// generator, its seeding, random() and getrandbits() from Modules/_randommodule.c, and
// _randbelow, randint, uniform, choices and sample from Lib/random.py. CPython is Copyright (c)
// 2001, 2002, 2003, 2004, 2005, 2006, 2007, 2008, 2009, 2010, 2011, 2012, 2013, 2014, 2015, 2016,
// 2017, 2018, 2019, 2020, 2021, 2022, 2023 Python Software Foundation; All Rights Reserved, and
// licensed under the Python Software Foundation License Version 2. This file stays under that
// licence, not the project's: see LICENSES/PSF-2.0.txt at the repository root. The generator and
// its seeding come from the MT19937 reference code, Copyright (C) 1997 - 2002, Makoto Matsumoto
// and Takuji Nishimura, All rights reserved, whose BSD notice THIRD_PARTY_NOTICES.md reproduces.
//
// Changed by Ottawa Cloud Consulting Inc., 2026: translated from C and Python to Go; only the
// methods that seedaudit calls are kept; the seed is one 32-bit word, not an integer of any size;
// getrandbits takes at most 64 bits; choices takes integer weights and returns the index of one
// pick; sample draws from range(n); the twist is one loop.

package main

import (
	"math"
	"math/bits"
	"sort"
)

// pyRandom is CPython 3.12's random.Random: MT19937 seeded by init_by_array, with the methods
// that the prototype's generator called. Each method draws exactly the 32-bit words that CPython
// draws, so one seed gives the prototype's stream, and its tables, row for row.
type pyRandom struct {
	mt  [624]uint32
	mti int
}

func newPyRandom(seed uint32) *pyRandom {
	r := &pyRandom{}
	r.mt[0] = 19650218
	for i := 1; i < len(r.mt); i++ {
		r.mt[i] = 1812433253*(r.mt[i-1]^(r.mt[i-1]>>30)) + uint32(i)
	}
	// init_by_array with the key [seed]: CPython splits a seed into 32-bit words.
	i := 1
	for range len(r.mt) {
		r.mt[i] = (r.mt[i] ^ ((r.mt[i-1] ^ (r.mt[i-1] >> 30)) * 1664525)) + seed
		if i++; i >= len(r.mt) {
			r.mt[0], i = r.mt[len(r.mt)-1], 1
		}
	}
	for range len(r.mt) - 1 {
		r.mt[i] = (r.mt[i] ^ ((r.mt[i-1] ^ (r.mt[i-1] >> 30)) * 1566083941)) - uint32(i)
		if i++; i >= len(r.mt) {
			r.mt[0], i = r.mt[len(r.mt)-1], 1
		}
	}
	r.mt[0] = 0x80000000
	r.mti = len(r.mt)
	return r
}

func (r *pyRandom) uint32() uint32 {
	const n, m, upper, lower = 624, 397, 0x80000000, 0x7fffffff
	mag01 := [2]uint32{0, 0x9908b0df}
	if r.mti >= n {
		for k := range n {
			y := r.mt[k]&upper | r.mt[(k+1)%n]&lower
			r.mt[k] = r.mt[(k+m)%n] ^ y>>1 ^ mag01[y&1]
		}
		r.mti = 0
	}
	y := r.mt[r.mti]
	r.mti++
	y ^= y >> 11
	y ^= y << 7 & 0x9d2c5680
	y ^= y << 15 & 0xefc60000
	return y ^ y>>18
}

// random is random.random(): 53 bits from two words.
func (r *pyRandom) random() float64 {
	a, b := r.uint32()>>5, r.uint32()>>6
	return (float64(a)*67108864.0 + float64(b)) * (1.0 / 9007199254740992.0)
}

// getrandbits is random.getrandbits(k) for 1 <= k <= 64. Past 32 bits, CPython fills words from
// the least significant and drops the low bits of the last word.
func (r *pyRandom) getrandbits(k int) uint64 {
	if k <= 32 {
		return uint64(r.uint32() >> (32 - k))
	}
	lo := uint64(r.uint32())
	return uint64(r.uint32()>>(64-k))<<32 | lo
}

// below is random._randbelow(n): getrandbits of n's bit length until the draw is below n.
func (r *pyRandom) below(n int) int {
	k := bits.Len(uint(n))
	v := r.getrandbits(k)
	for v >= uint64(n) {
		v = r.getrandbits(k)
	}
	return int(v)
}

// randint is random.randint(a, b), both ends included.
func (r *pyRandom) randint(a, b int) int { return a + r.below(b-a+1) }

func (r *pyRandom) uniform(a, b float64) float64 { return a + (b-a)*r.random() }

// weighted is random.choices(population, weights)[0] as an index: a bisect of the cumulative
// weights.
func (r *pyRandom) weighted(weights []int) int {
	cum := make([]float64, len(weights))
	total := 0
	for i, w := range weights {
		total += w
		cum[i] = float64(total)
	}
	x := r.random() * float64(total)
	return sort.Search(len(cum)-1, func(i int) bool { return x < cum[i] })
}

// sample is random.sample(range(n), k): a partial shuffle of a pool when n is small next to the
// set that k picks would need, and otherwise picks with rejection of repeats.
func (r *pyRandom) sample(n, k int) []int {
	out := make([]int, k)
	setsize := 21
	if k > 5 {
		setsize += int(math.Pow(4, math.Ceil(math.Log(float64(k*3))/math.Log(4))))
	}
	if n <= setsize {
		pool := make([]int, n)
		for i := range pool {
			pool[i] = i
		}
		for i := range k {
			j := r.below(n - i)
			out[i] = pool[j]
			pool[j] = pool[n-i-1]
		}
		return out
	}
	picked := map[int]bool{}
	for i := range k {
		j := r.below(n)
		for picked[j] {
			j = r.below(n)
		}
		picked[j] = true
		out[i] = j
	}
	return out
}
