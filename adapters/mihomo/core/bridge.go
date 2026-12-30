// SPDX-License-Identifier: AGPL-3.0-only
package main

/*
#include <stdint.h>
#include <stdlib.h>
typedef void (*completion)(void *, int);
static inline void complete(completion fn, void *op, int n) { fn(op, n); }
typedef int (*archiveCallback)(void *, const void *, int);
static inline int passArchive(archiveCallback fn, void *dst, const void *data, int n) { return fn(dst, data, n); }
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	M "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/sing/common"
	"github.com/metacubex/sing/common/network"
)

var (
	streams sync.Map
	nextID  atomic.Int64
	setup   sync.Once
)

func recoverStatus(result *C.int) {
	if recover() != nil {
		*result = -1
	}
}

func encode(value any, out unsafe.Pointer, capacity C.int) C.int {
	b, err := json.Marshal(value)
	if err != nil || len(b) > int(capacity) {
		return -1
	}
	copy(unsafe.Slice((*byte)(out), int(capacity)), b)
	return C.int(len(b))
}

// The Rust caller serializes subscription replacements. A bad candidate
// never partially alters live policy or enables a default direct outbound.
//
//export PLApply
func PLApply(data unsafe.Pointer, length C.int, replay C.int, save C.archiveCallback, destination unsafe.Pointer, preview, legacyCapture C.int, choices *C.char, home *C.char, out unsafe.Pointer, capacity C.int) (result C.int) {
	// Only errors before publish are recoverable. A failure across the
	// commit boundary must stop the session, never resume a stale snapshot.
	defer func() {
		if recover() != nil {
			result = -3
		}
	}()
	setup.Do(func() { M.SetHomeDir(C.GoString(home)) })
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	var saved defaults
	if choices != nil && json.Unmarshal([]byte(C.GoString(choices)), &saved) != nil {
		return -1
	}
	archive := &sourceArchive{replay: replay != 0, omitCapture: legacyCapture == 0}
	p, err := compileArchive(ctx, C.GoBytes(data, length), saved, archive)
	if errors.Is(err, choiceMissing) {
		return -4
	}
	if errors.Is(err, providerError) {
		return -2
	}
	if err != nil {
		return -1
	}
	if !archive.replay {
		defer clear(archive.data)
		if save == nil || len(archive.data) == 0 || C.passArchive(save, destination, unsafe.Pointer(unsafe.SliceData(archive.data)), C.int(len(archive.data))) != 1 {
			p.close()
			return -1
		}
	}
	changed := false
	if preview != 0 {
		defer p.close()
	} else {
		changed = publish(p)
		active.RLock()
		defer active.RUnlock()
		p = active.p
	}
	publication := struct {
		State        state    `json:"state"`
		Catalog      catalog  `json:"catalog"`
		Capture      []string `json:"capture"`
		Changed      bool     `json:"changed"`
		BaseMode     string   `json:"base_mode,omitempty"`
		BaseSelected []uint16 `json:"base_selected"`
	}{p.state(), p.catalog, p.capture, changed, archive.baseMode, archive.selected}
	// JSON escaping can expand a pathological catalog beyond the fixed FFI
	// buffer. Bound the projection without changing the actual policy.
	n := encode(publication, out, capacity)
	for n < 1 && len(publication.Catalog.Routes) > 0 {
		rows := publication.Catalog.Routes
		publication.Catalog.Truncated = true
		keep := len(rows) / 2
		end := len(rows)
		for end > 0 && rows[end-1].Hit.Table != "" {
			end--
		}
		if keep == 0 || end <= keep {
			publication.Catalog.Routes = rows[:keep]
		} else {
			tail := min(keep, 16)
			publication.Catalog.Routes = slices.Concat(rows[:keep-tail], rows[end-tail:end])
		}
		n = encode(publication, out, capacity)
	}
	if n < 1 {
		return -3
	}
	return n
}

//export PLChoose
func PLChoose(group, member C.int) (result C.int) {
	defer recoverStatus(&result)
	active.Lock()
	defer active.Unlock()
	if active.p == nil || active.p.choose(int(group), int(member)) != nil {
		return -1
	}
	return 0
}

//export PLDial
func PLDial(target, group *C.char, udp C.int, report **C.char) (result C.int64_t) {
	defer func() {
		if recover() != nil {
			result = -1
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var trace *decision
	if report != nil {
		trace = &decision{}
	}
	var bound *string
	if group != nil {
		label := C.GoString(group)
		bound = &label
	}
	c, err := dialNetwork(ctx, C.GoString(target), trace, bound, udp != 0)
	if trace != nil && trace.Exit != nil {
		if b, e := json.Marshal(trace); e == nil {
			*report = C.CString(string(b))
		}
	}
	if errors.Is(err, rejected) {
		return -2
	}
	if errors.Is(err, choiceMissing) {
		return -3
	}
	if errors.Is(err, udpUnsupported) {
		return -4
	}
	if err != nil {
		return -1
	}
	id := nextID.Add(1)
	streams.Store(id, c)
	return C.int64_t(id)
}

//export PLFreeReport
func PLFreeReport(text *C.char) {
	C.free(unsafe.Pointer(text))
}

// Rust lends one stable, exclusive allocation per direction. Always return
// ownership exactly once, even on close or panic. Waiting on a Go socket must
// not occupy the Rust scheduler's bounded blocking pool.
//
//export PLSubmit
func PLSubmit(id C.int64_t, buf unsafe.Pointer, length, read C.int, op unsafe.Pointer, done C.completion) {
	go func() {
		result := C.int(-1)
		defer func() { C.complete(done, op, result) }()
		result = transfer(int64(id), buf, length, read != 0)
	}()
}

func transfer(id int64, buf unsafe.Pointer, length C.int, read bool) (result C.int) {
	defer recoverStatus(&result)
	value, ok := streams.Load(id)
	if !ok {
		return -1
	}
	conn := value.(net.Conn)
	if peer, ok := conn.(*packetPeer); ok {
		// Zero length is an actual datagram, never EOF or a half-close.
		b := unsafe.Slice((*byte)(buf), int(length))
		var n int
		var err error
		if read {
			n, err = peer.Read(b)
		} else {
			n, err = peer.Write(b)
		}
		if err != nil {
			return -1
		}
		return C.int(n)
	}
	if read {
		n, err := conn.Read(unsafe.Slice((*byte)(buf), int(length)))
		if n == 0 && !errors.Is(err, io.EOF) {
			return -1
		}
		return C.int(n)
	}
	if length == 0 {
		// Unwrap Mihomo's extended/chain wrappers just as its own relay does.
		if c, ok := common.Cast[network.WriteCloser](conn); ok {
			if c.CloseWrite() != nil {
				return -1
			}
		}
		return 0
	}
	b := unsafe.Slice((*byte)(buf), int(length))
	for len(b) > 0 {
		n, err := conn.Write(b)
		if err != nil || n <= 0 {
			return -1
		}
		b = b[n:]
	}
	return length
}

//export PLClose
func PLClose(id C.int64_t) {
	defer func() { _ = recover() }()
	if value, ok := streams.LoadAndDelete(int64(id)); ok {
		_ = value.(net.Conn).Close()
	}
}

//export PLStop
func PLStop() {
	streams.Range(func(k, v any) bool {
		PLClose(C.int64_t(k.(int64)))
		return true
	})
	active.Lock()
	defer active.Unlock()
	if active.p != nil {
		active.p.close()
		active.p = nil
	}
}
