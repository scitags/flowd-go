package types

import (
	"sync"
)

type Entry struct {
	C chan *FlowID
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

func (fc *FlowCache) Get(key uint64) (Entry, bool) {
	fc.Lock()
	cache, ok := fc.cache[key]
	fc.Unlock()
	return cache, ok
}

func (fc *FlowCache) Insert(key uint64) (Entry, bool) {
	e := Entry{
		C: make(chan *FlowID),
	}

	fc.Lock()
	_, ok := fc.cache[key]
	if !ok {
		fc.cache[key] = e
	}
	fc.Unlock()

	return e, ok
}

func (fc *FlowCache) Remove(key uint64) {
	fc.Lock()
	close(fc.cache[key].C)
	delete(fc.cache, key)
	fc.Unlock()
}
