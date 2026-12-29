// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/binary"
	"io"

	"github.com/klauspost/compress/zstd"
	P "github.com/metacubex/mihomo/constant/provider"
	RP "github.com/metacubex/mihomo/rules/provider"
)

// Mihomo's MRS reader allocates from the embedded lengths. Validate the v1
// container before passing an untrusted response to its native matcher.
func validMRS(raw []byte, behavior P.RuleBehavior) bool {
	if behavior != P.Domain && behavior != P.IPCIDR {
		return false
	}
	const limit = 16 << 20
	dec, err := zstd.NewReader(bytes.NewReader(raw), zstd.WithDecoderMaxMemory(limit), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return false
	}
	defer dec.Close()
	data, err := io.ReadAll(io.LimitReader(dec, limit+1))
	if err != nil || len(data) > limit || len(data) < 22 ||
		!bytes.Equal(data[:4], RP.MrsMagicBytes[:]) || data[4] != behavior.Byte() {
		return false
	}
	count := binary.BigEndian.Uint64(data[5:])
	if count == 0 || count > 500000 {
		return false
	}
	data = data[13:]
	take := func(width int) []byte {
		if len(data) < 8 {
			return nil
		}
		n := binary.BigEndian.Uint64(data)
		data = data[8:]
		if n > uint64(len(data)/width) {
			return nil
		}
		length := int(n) * width
		v := data[:length]
		data = data[length:]
		return v
	}
	if take(1) == nil || len(data) == 0 || data[0] != 1 {
		return false
	}
	data = data[1:]
	if behavior == P.IPCIDR {
		ranges := take(32)
		return len(ranges) > 0 && len(ranges)/32 <= 500000 && len(data) == 0
	}
	leaves, bitmap, labels := take(8), take(8), take(1)
	n := len(labels)
	if len(data) != 0 || n == 0 || len(leaves) != (n+64)/64*8 || len(bitmap) != (2*n+64)/64*8 {
		return false
	}
	// A breadth-first trie encodes each node as one zero per child followed
	// by a one. Bound the depth before any recursive expansion for split DNS.
	bit := func(words []byte, i int) bool {
		return binary.BigEndian.Uint64(words[i/64*8:])&(uint64(1)<<(i%64)) != 0
	}
	nodes, next, index, terminals := 1, 1, 0, 0
	for depth, first := 0, 0; first < nodes; depth++ {
		if depth > 255 {
			return false
		}
		for node := first; node < nodes; node++ {
			leaf := bit(leaves, node)
			if leaf {
				terminals++
			}
			start := index
			for index <= 2*n && !bit(bitmap, index) {
				next++
				if next > n+1 {
					return false
				}
				index++
			}
			if index > 2*n || (!leaf && start == index) {
				return false
			}
			index++
		}
		first, nodes = nodes, next
	}
	return index == 2*n+1 && terminals > 0 && uint64(terminals) <= count*2
}
