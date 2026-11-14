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
		prog, err = chooseProgram(b.MarkingStrategy, b.MatchAll, b.DebugMode, b.MatchOnlySrcPort)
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
			// Try to remove and recreate the qdisc
			if b.RemoveQdisc {
				if err := b.nl.RemoveFilterQdisc(iface); err != nil {
					return nil, fmt.Errorf("error forcefully removing clsact qdisc for interface %q: %w", iface, err)
				}
				if err := b.nl.CreateFilterQdisc(iface); err != nil {
					b.Cleanup()
					return nil, fmt.Errorf("error creating the clsact qdisc for interface %q: %w", iface, err)
				}
			} else {
				b.Cleanup()
				return nil, fmt.Errorf("error creating the clsact qdisc for interface %q: %w", iface, err)
			}
		}

		if err := b.nl.AttachEbpfProgram(iface, coll.Programs[PROG_NAME], true); err != nil {
			b.Cleanup()
			return nil, fmt.Errorf("error attaching the eBPF program to %q: %w", iface, err)
		}
	}

	// Initialise the random number generator
	slog.Debug("initialising the random number generator")
	b.rGen = rand.New(rand.NewSource(time.Now().UnixNano()))

	return &b, nil
}

func (b *MarkerBackend) FlowStart(f types.FlowID, flowHash uint64, fic <-chan *types.FlowInfo) chan types.FinalFlowInfo {
	slog.Debug("start serving flow", "hash", flowHash, "backend", b.String())

	flowTag := b.genFlowTag(f.Experiment, f.Activity)

	rawDstIPHi, rawDstIPLo := extractHalves(f.Dst.Addr())
	ebpfFlowHash := FlowFourTuple{
		IPv6Hi:  rawDstIPHi,
		IPv6Lo:  rawDstIPLo,
		DstPort: uint32(f.Dst.Port()),
		SrcPort: uint32(f.Src.Port()),
	}

	if b.MatchOnlySrcPort {
		slog.Debug("overwriting the destination port")
		ebpfFlowHash.DstPort = 0
	}

	if err := b.coll.Maps[MAP_NAME].Update(ebpfFlowHash, flowTag, ebpf.UpdateAny); err != nil {
		slog.Error("error inserting map value, won't mark traffic", "hash", flowHash, "err", err, "ebpfFlowHash", ebpfFlowHash, "flowTag", flowTag)
		return nil
	}
	slog.Debug("inserted map entry", "hash", flowHash, "ebpfFlowHash", ebpfFlowHash, "flowTag", flowTag)

	// We need to ingest flow information not to block broadcasting!
	go func() {
		if fic == nil {
			return
		}
		for fi := range fic {
			slog.Debug("got flow info", "hash", flowHash, "fi.Cong", fi.Cong)
		}
	}()

	return nil
}

func (b *MarkerBackend) FlowEnd(f types.FlowID, flowHash uint64, usageChan chan types.FinalFlowInfo) {
	slog.Debug("stop serving flow", "hash", flowHash, "backend", b.String())

	rawDstIPHi, rawDstIPLo := extractHalves(f.Dst.Addr())
	ebpfFlowHash := FlowFourTuple{
		IPv6Hi:  rawDstIPHi,
		IPv6Lo:  rawDstIPLo,
		DstPort: uint32(f.Dst.Port()),
		SrcPort: uint32(f.Src.Port()),
	}

	if err := b.coll.Maps[MAP_NAME].Delete(ebpfFlowHash); err != nil {
		slog.Error("error deleting map entry", "hash", flowHash, "err", err, "ebpfFlowHash", ebpfFlowHash)
	}
	slog.Debug("deleted map entry", "hash", flowHash, "ebpfFlowHash", ebpfFlowHash)
}

func (b *MarkerBackend) Cleanup() error {
	slog.Debug("cleaning up the marker backend")

	// Remove all the qdiscs and filters
	b.nl.Close(b.RemoveQdisc)

	// Unload the eBPF program
	b.coll.Close()

	return nil
}
