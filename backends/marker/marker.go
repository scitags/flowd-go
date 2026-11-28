//go:build linux && ebpf

package marker

import (
	"fmt"
	"log/slog"
	"os"
	"time"

	"math/rand"

	"github.com/cilium/ebpf"
	"github.com/scitags/flowd-go/types"
)

// Note ports are 32 bits because the struct (and its eBPF counterpart)
// are 8 bytes aligned given the internal uint64s!
type FlowFourTuple struct {
	IPv6Hi  uint64
	IPv6Lo  uint64
	DstPort uint32
	SrcPort uint32
}

type MarkerBackend struct {
	Config

	coll *ebpf.Collection
	nl   *NetlinkClient
	rGen *rand.Rand

	flowCache types.FlowCache
}

func (b *MarkerBackend) String() string {
	return "marker"
}

func NewMarkerBackend(c *Config) (*MarkerBackend, error) {
	slog.Debug("initialising the marker backend")
	b := MarkerBackend{Config: *c}

	// If we need to discover interfaces with public IPv6 addresses simply
	// pull the rug form underneath the configuration.
	if b.DiscoverInterfaces {
		if len(b.TargetInterfaces) != 0 {
			slog.Warn("specified target interfaces will be overridden", "originalTargetInterfaces", b.TargetInterfaces)
		}

		targetInterfaces, err := discoverInterfaces()
		if err != nil {
			return nil, fmt.Errorf("couldn't discover target interfaces: %w", err)
		}
		b.TargetInterfaces = targetInterfaces
	}

	nl, err := NewNetlinkClient()
	if err != nil {
		return nil, fmt.Errorf("error opening the netlink client: %w", err)
	}
	b.nl = nl

	var prog []byte
	if b.ProgramPath != "" {
		slog.Debug("loading the provided eBPF program", "path", b.ProgramPath)
		prog, err = os.ReadFile(b.ProgramPath)
		if err != nil {
			return nil, fmt.Errorf("error reading user provided program: %w", err)
		}
	} else {
		prog, err = chooseProgram(b.MarkingStrategy, b.MatchAll, b.DebugMode)
		if err != nil {
			return nil, fmt.Errorf("error choosing an embedded eBPF program: %w", err)
		}
	}

	// Time to load the program into the kernel
	coll, err := loadProg(prog)
	if err != nil {
		return nil, fmt.Errorf("error loading the eBPF program: %w", err)
	}
	b.coll = coll

	// Time to create the qdiscs and attach the program.
	for _, iface := range b.TargetInterfaces {
		if err := b.nl.CreateFilterQdisc(iface); err != nil {
			b.Cleanup()
			return nil, fmt.Errorf("error creating the clsact qdisc for interface %q: %w", iface, err)
		}

		if err := b.nl.AttachEbpfProgram(iface, coll.Programs[PROG_NAME], true); err != nil {
			b.Cleanup()
			return nil, fmt.Errorf("error attaching the eBPF program to %q: %w", iface, err)
		}
	}

	// Initialise the random number generator
	slog.Debug("initialising the random number generator")
	b.rGen = rand.New(rand.NewSource(time.Now().UnixNano()))

	b.flowCache = *types.NewFlowCache(100)

	return &b, nil
}

func (b *MarkerBackend) Run(done <-chan struct{}, inChan <-chan types.FlowID) {
	slog.Debug("running the marker backend")

	for {
		select {
		case flowID, ok := <-inChan:
			if !ok {
				slog.Warn("somebody closed the input channel!")
				return
			}

			flowHash := types.HashFlowID(flowID)

			slog.Debug("got a flowID", "flowHash", flowHash, "src", flowID.Src, "dst", flowID.Dst)

			if flowID.Family != types.IPv6 {
				slog.Debug("ignoring IPv4 flow", "flowHash", flowHash)
				continue
			}

			switch flowID.State {
			case types.START:
				cacheEntry, ok := b.flowCache.Insert(flowHash, time.Now())
				if ok {
					slog.Warn("flowID was already in cache", "flowHash", flowHash)
					continue
				}
				go b.serveFlow(cacheEntry.C, flowID)

			case types.END:
				cacheEntry, ok := b.flowCache.Get(flowHash)
				if !ok {
					slog.Debug("flow not present in cache, ignoring", "flowHash", flowHash)
					continue
				}
				cacheEntry.C <- &flowID
			default:
				slog.Error("wrong flow state made it here", "flowHash", flowHash, "State", flowID.State)
			}
		case <-done:
			slog.Debug("cleanly exiting the ebpf backend")
			return
		}
	}
}

func (b *MarkerBackend) serveFlow(fc <-chan *types.FlowID, startFlowID types.FlowID) {
	flowHash := types.HashFlowID(startFlowID)
	defer b.flowCache.Remove(flowHash)

	slog.Debug("started flow-serving goroutine", "flowHash", flowHash)

	flowTag := b.genFlowTag(startFlowID.Experiment, startFlowID.Activity)

	rawDstIPHi, rawDstIPLo := extractHalves(startFlowID.Dst.Addr())
	ebpfFlowHash := FlowFourTuple{
		IPv6Hi:  rawDstIPHi,
		IPv6Lo:  rawDstIPLo,
		DstPort: uint32(startFlowID.Dst.Port()),
		SrcPort: uint32(startFlowID.Src.Port()),
	}

	if err := b.coll.Maps[MAP_NAME].Update(ebpfFlowHash, flowTag, ebpf.UpdateAny); err != nil {
		slog.Error("error inserting map value, won't mark traffic", "flowHash", flowHash, "err", err, "ebpfFlowHash", ebpfFlowHash, "flowTag", flowTag)
		return
	}
	slog.Debug("inserted map entry", "flowHash", flowHash, "ebpfFlowHash", ebpfFlowHash, "flowTag", flowTag)

	// Make sure the key is always deleted from the eBPF map
	defer func() {
		if err := b.coll.Maps[MAP_NAME].Delete(ebpfFlowHash); err != nil {
			slog.Error("error deleting map entry", "flowHash", flowHash, "err", err, "ebpfFlowHash", ebpfFlowHash)
		}
		slog.Debug("deleted map entry", "flowHash", flowHash, "ebpfFlowHash", ebpfFlowHash)

	}()

	// We need to ingest flow information not to block broadcasting!
	for t, fic := range startFlowID.FlowInfoChans {
		if fic == nil {
			continue
		}
		go func() {
			for fi := range fic {
				slog.Debug("got flow info", "flowHash", flowHash, "fi.Cong", fi.Cong, "t", t)
			}
		}()
	}

	select {
	case <-fc:
		slog.Debug("cleanly stopping marking", "flowHash", flowHash, "ebpfFlowHash", ebpfFlowHash)
		return

	// This flowID is stale...
	case <-time.Tick(b.StaleThreshold):
		slog.Debug("flow's stale, stopping marking", "flowHash", flowHash, "ebpfFlowHash", ebpfFlowHash)
		return
	}
}

func (b *MarkerBackend) Cleanup() error {
	slog.Debug("cleaning up the marker backend")

	// Remove all the qdiscs and filters
	b.nl.Close(b.RemoveQdisc)

	// Unload the eBPF program
	b.coll.Close()

	return nil
}
