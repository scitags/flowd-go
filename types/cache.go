package types

import (
	"log/slog"
	"sync"
)

type Entry struct {
	C chan any
}

// Type FlowCache synchronises access to an embedded map by
// competing goroutines. We could consider leveraging a sync.Map
// instead, but it doesn't really fit our use case.
type FlowCache struct {
	sync.Mutex
	cache map[uint64]Entry
}

func NewFlowCache(cap int) *FlowCache {
	return &FlowCache{cache: make(map[uint64]Entry, cap)}
}

func (fc *FlowCache) Send(key uint64, v any) bool {
	fc.Lock()
	defer fc.Unlock()
	e, ok := fc.cache[key]
	if !ok {
		return false
	}

	select {
	case e.C <- v:
	default:
		slog.Warn("tried so send to channel with no receiver", "hash", key)
	}

	return true
}

func (fc *FlowCache) Insert(key uint64) (Entry, bool) {
	n := Entry{
		C: make(chan any),
	}

	fc.Lock()
	defer fc.Unlock()
	e, ok := fc.cache[key]
	if !ok {
		fc.cache[key] = n
		e = n
	}

	return e, ok
}

func (fc *FlowCache) Remove(key uint64) bool {
	fc.Lock()
	defer fc.Unlock()
	e, ok := fc.cache[key]
	if !ok {
		return false
	}
	close(e.C)
	delete(fc.cache, key)
	return true
}
