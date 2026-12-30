// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"slices"
)

// An archive lives for one compilation only. Replay uses precisely the
// document and provider responses that passed the original validation. Names
// are keyed by kind as in sources(), including for binary MRS responses.
type sourceArchive struct {
	omitCapture bool
	replay      bool
	data        []byte
	baseMode    string
	selected    []uint16
	geo         map[string]bool
}

func (a *sourceArchive) add(key string, data []byte) {
	id := sha256.Sum256([]byte(key))
	a.data = append(a.data, id[:]...)
	a.data = binary.BigEndian.AppendUint32(a.data, uint32(len(data)))
	a.data = append(a.data, data...)
}

func (a *sourceArchive) take(key string, limit int) ([]byte, error) {
	id := sha256.Sum256([]byte(key))
	if len(a.data) < 36 || !bytes.Equal(id[:], a.data[:32]) {
		return nil, invalid
	}
	n := int(binary.BigEndian.Uint32(a.data[32:36]))
	if n <= 0 || n > limit || n > len(a.data)-36 {
		return nil, invalid
	}
	part := a.data[36 : 36+n : 36+n]
	a.data = a.data[36+n:]
	return part, nil
}

func (a *sourceArchive) providers(ctx context.Context, links map[string]download, data map[string][]byte) error {
	if a == nil {
		return fetchAll(ctx, links, data)
	}
	if !a.replay {
		if err := fetchAll(ctx, links, data); err != nil {
			return err
		}
	}
	for _, k := range slices.Sorted(maps.Keys(links)) {
		if a.replay {
			b, err := a.take(k, 8<<20)
			if err != nil {
				return err
			}
			data[k] = b
		} else {
			a.add(k, data[k])
		}
	}
	total := 0
	for _, b := range data {
		total += len(b)
	}
	if total > 32<<20 {
		return invalid
	}
	return nil
}

func (a *sourceArchive) defaults(p *policy) error {
	if a == nil || a.replay {
		return nil
	}
	a.baseMode = p.mode
	a.selected = make([]uint16, 0, len(p.selectors))
	for _, s := range p.selectors {
		current := s.Selector.Now()
		idx := 0
		members := s.Proxies()
		for idx < len(members) && members[idx].Name() != current {
			idx++
		}
		if idx == len(members) || idx > 65535 {
			return invalid
		}
		a.selected = append(a.selected, uint16(idx))
	}
	return nil
}
