package enricher

import (
	"sync"

	"github.com/scitags/flowd-go/types"
)

type Entry struct {
	C chan *types.FlowInfo
}

// We could consider using sync.Map, but it doesn't really fit
// our use case...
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

func (fc *FlowCache) GetLock(key uint64) (Entry, *sync.Mutex, bool) {
	fc.Lock()
	cache, ok := fc.cache[key]
	return cache, &fc.Mutex, ok
}

func (fc *FlowCache) Insert(key uint64) (Entry, bool) {
	e := Entry{
		C: make(chan *types.FlowInfo),
	}

	fc.Lock()
	_, ok := fc.cache[key]
	if !ok {
		fc.cache[key] = e
	}
	fc.Unlock()

	return e, ok
}

func (fc *FlowCache) Remove(key uint64) bool {
	fc.Lock()
	e, ok := fc.cache[key]
	if !ok {
		fc.Unlock()
		return false
	}
	close(e.C)
	delete(fc.cache, key)
	fc.Unlock()
	return true
}
