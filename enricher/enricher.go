//go:build linux && ebpf

package enricher

import (
	_ "embed"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"

	"github.com/scitags/flowd-go/internal/progs"
	"github.com/scitags/flowd-go/types"
)

type Enricher struct {
	coll   *ebpf.Collection
	link   link.Link
	reader *ringbuf.Reader

	wg *sync.WaitGroup

	cache *types.FlowCache
}

func (e *Enricher) String() string {
	return "eBPF enricher"
}

func (e *Enricher) Cleanup() error {
	// Note the ringbuff reader is closed by CloseBuffer
	err := e.link.Close()
	e.coll.Close()

	if err != nil {
		return fmt.Errorf("error closing the link: %w", err)
	}

	return nil
}

func NewEnricher(conf *Config) (*Enricher, error) {
	slog.Debug("initialising the eBPF backend")

	e := Enricher{}

	var err error
	cgroupPath := ""
	if conf.CgroupPath != "" {
		cgroupPath = conf.CgroupPath
	} else {
		cp, err := GetCgroupInfo()
		if err != nil {
			return nil, fmt.Errorf("couldn't get cgroup information: %w", err)
		}
		cgroupPath = "/sys/fs/cgroup" + cp
	}

	var prog []byte
	if conf.ProgramPath != "" {
		slog.Debug("loading the provided eBPF program", "path", conf.ProgramPath)
		prog, err = os.ReadFile(conf.ProgramPath)
		if err != nil {
			return nil, fmt.Errorf("error reading user provided program: %w", err)
		}
	} else {
		progPath, err := craftProgramPath(conf.Strategy, conf.DebugMode)
		if err != nil {
			return nil, fmt.Errorf("error crafting the embedded program's path: %w", err)
		}
		prog, err = progs.GetEnricherProgram(progPath)
		if err != nil {
			return nil, fmt.Errorf("error choosing an embedded eBPF program: %w", err)
		}
	}

	// Short-circuit polling configuration for transition-based acquisition
	if conf.Strategy == Transition {
		conf.Period = 0
	}

	coll, err := loadProg(prog, conf.Period)
	if err != nil {
		return nil, fmt.Errorf("error loading the eBPF program: %w", err)
	}
	e.coll = coll

	rd, err := ringbuf.NewReader(coll.Maps[RINGBUFF_NAME])
	if err != nil {
		e.coll.Close()
		return nil, fmt.Errorf("error setting up the ringbuffer reader: %w", err)
	}
	e.reader = rd

	slog.Debug("attaching program", "cgroup", cgroupPath)
	link, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Program: e.coll.Programs[PROG_NAME],
		Attach:  ebpf.AttachCGroupSockOps,
	})
	if err != nil {
		e.coll.Close()
		return nil, fmt.Errorf("couldn't attach the program to the given cgroup: %w", err)
	}
	e.link = link

	info, err := link.Info()
	if err != nil {
		slog.Warn("error getting link info", "err", err)
	} else {
		slog.Debug("link", "info", info, "iinfo", info.ID)
	}

	// Sync the reader goroutine
	e.wg = &sync.WaitGroup{}

	e.cache = types.NewFlowCache(10)

	return &e, nil
}

// Pulled from cilium examples, should we do something fancy like this?
func findCgroupPath() (string, error) {
	cgroupPath := "/sys/fs/cgroup"

	var st syscall.Statfs_t
	err := syscall.Statfs(cgroupPath, &st)
	if err != nil {
		return "", err
	}
	isCgroupV2Enabled := st.Type == unix.CGROUP2_SUPER_MAGIC
	if !isCgroupV2Enabled {
		cgroupPath = filepath.Join(cgroupPath, "unified")
	}
	return cgroupPath, nil
}

func (e *Enricher) closeBuffer(done <-chan struct{}) {
	<-done
	slog.Debug("cleanly exiting the ebpf enricher")
	e.reader.Close()
}

func (e *Enricher) Run(done <-chan struct{}) {
	slog.Debug("begin reading the ring buffer")

	var rec ringbuf.Record
	var tcpInfo TcpInfo

	go e.closeBuffer(done)

	for {
		// Blocking reads will be unblocked by closing the reader from
		// underneath the ReadInto call.
		err := e.reader.ReadInto(&rec)
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				slog.Debug("received signal, exiting...")
				return
			}
			slog.Error("error reading data from the ring buffer", "err", err)
			continue
		}

		if err := tcpInfo.UnmarshalBinary(rec.RawSample); err != nil {
			slog.Warn("error unmarshaling event", "err", err)
		}

		slog.Debug("TCP state info", "oldState", types.State(tcpInfo.State), "newState", types.State(tcpInfo.NewState))

		fi := tcpInfoToFlowInfo(tcpInfo)

		hash := types.HashFlowID(
			types.FlowID{
				Src: netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(tcpInfo.SrcPort)),
				Dst: netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(tcpInfo.DstPort)),
			},
		)

		if !e.cache.Send(hash, &fi) {
			if !e.cache.Send(types.HashFlowID(types.FlowID{
				Src: netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(tcpInfo.DstPort)),
				Dst: netip.AddrPortFrom(netip.IPv6Unspecified(), uint16(tcpInfo.SrcPort)),
			}), &fi) {
				slog.Warn("got information for nonexistent flow", "src", tcpInfo.SrcPort, "dst", tcpInfo.DstPort)
			}
		}
	}
}

func (e *Enricher) WatchFlow(flowID types.FlowID) (*types.Entry, error) {
	if err := e.coll.Maps[MAP_NAME].Update(
		FlowSpec{DstPort: uint32(flowID.Dst.Port()), SrcPort: uint32(flowID.Src.Port())}, byte(0xFF), ebpf.UpdateAny,
	); err != nil {
		return nil, fmt.Errorf("error inserting flow spec into eBPF map: %w", err)
	}

	// Insert a 'mirrored' version of the {src,dst} port pair to handle the case where the machine
	// we're running on **receives** the transfer.
	if err := e.coll.Maps[MAP_NAME].Update(
		FlowSpec{DstPort: uint32(flowID.Src.Port()), SrcPort: uint32(flowID.Dst.Port())}, byte(0xFF), ebpf.UpdateAny,
	); err != nil {
		return nil, fmt.Errorf("error inserting mirror flow spec into eBPF map: %w", err)
	}

	// eBPF samples only contain port numbers (even though they could contain IP addresses too...)
	// Simply force the IPvX addresses for computing the hashes.
	hash := types.HashFlowID(
		types.FlowID{
			Src: netip.AddrPortFrom(netip.IPv6Unspecified(), flowID.Src.Port()),
			Dst: netip.AddrPortFrom(netip.IPv6Unspecified(), flowID.Dst.Port()),
		},
	)
	slog.Debug("watching flow", "hash", types.HashFlowID(flowID))

	entry, ok := e.cache.Insert(hash)
	if ok {
		slog.Warn("an entry for this flowID already existed", "flowID", flowID)
	}

	return &entry, nil
}

// Should we simply wait for an
func (e *Enricher) UnwatchFlow(flowID types.FlowID) bool {
	fullHash := types.HashFlowID(flowID)

	slog.Debug("removing flow from ebpf map", "hash", fullHash)
	if err := e.coll.Maps[MAP_NAME].Delete(FlowSpec{DstPort: uint32(flowID.Dst.Port()), SrcPort: uint32(flowID.Src.Port())}); err != nil {
		slog.Warn("error deleting flow spec from ebpf map", "hash", fullHash, "err", err)
	}

	if err := e.coll.Maps[MAP_NAME].Delete(FlowSpec{DstPort: uint32(flowID.Src.Port()), SrcPort: uint32(flowID.Dst.Port())}); err != nil {
		slog.Warn("error deleting flow spec from ebpf map", "hash", fullHash, "err", err)
	}

	hash := types.HashFlowID(
		types.FlowID{
			Src: netip.AddrPortFrom(netip.IPv6Unspecified(), flowID.Src.Port()),
			Dst: netip.AddrPortFrom(netip.IPv6Unspecified(), flowID.Dst.Port()),
		},
	)
	slog.Debug("marking flow for removal", "hash", fullHash, "slimHash", hash)
	return e.cache.Remove(hash)
}
