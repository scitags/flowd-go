//go:build !linux || !ebpf

package enricher

import (
	"time"

	"github.com/scitags/flowd-go/types"
)

type Enricher struct{}

func NewEnricher(conf *Config) (*Enricher, error) { return nil, nil }

func (e *Enricher) String() string {
	return "eBPF enricher stub"
}

func (e *Enricher) Run(done <-chan struct{}) {}
func (e *Enricher) WatchFlow(flowID types.FlowID) (*Poller, error) {
	return nil, nil
}
func (e *Enricher) ForgetFlow(flowID types.FlowID) (time.Time, bool) { return time.Time{}, false }
func (e *Enricher) Cleanup() error                                   { return nil }
