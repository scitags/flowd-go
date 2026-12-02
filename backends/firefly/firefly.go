package firefly

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/scitags/flowd-go/internal/stun"
	"github.com/scitags/flowd-go/types"
)

type FireflyBackend struct {
	Config

	collectorConn net.Conn
	pubIpMap      map[netip.Addr]netip.Addr
}

func (b *FireflyBackend) String() string {
	return "Firefly"
}

func NewFireflyBackend(c *Config) (*FireflyBackend, error) {
	b := FireflyBackend{Config: *c}
	slog.Debug("initialising the firefly backend")

	if b.SendToCollector {
		conn, err := net.Dial("udp", parseCollectorAddress(b.CollectorAddress, b.CollectorPort))
		if err != nil {
			return nil, fmt.Errorf("couldn't initialize UDP socket: %w", err)
		}
		b.collectorConn = conn
	}

	if c.Stun != nil {
		slog.Debug("mapping private addresses to public ones")
		pubIpMap, err := stun.GetPublicAddresses(*c.Stun)
		if err != nil {
			return nil, fmt.Errorf("couldn't resolve private to public addresses: %w", err)
		}
		b.pubIpMap = pubIpMap
	}

	return &b, nil
}

func (b *FireflyBackend) FlowStart(f types.FlowID, flowHash uint64, fic <-chan *types.FlowInfo) chan types.FinalFlowInfo {
	slog.Debug("start serving flow", "hash", flowHash, "backend", b.String())

	var usageChan chan types.FinalFlowInfo = nil
	if b.Enrich && fic != nil {
		if b.OnlyEnd {
			slog.Debug("starting endEvent goroutine", "hash", flowHash)
			usageChan = make(chan types.FinalFlowInfo)
			go b.endEvent(fic, usageChan, flowHash)
		} else {
			slog.Debug("starting periodicFFs goroutine", "hash", flowHash)
			go b.periodicFFs(f, fic)
		}
	}

	// Rewrite private source IP address
	if len(b.pubIpMap) > 0 {
		pubIp, ok := b.pubIpMap[f.Src.Addr()]
		if ok {
			slog.Debug("rewriting private ip", "privIp", f.Src.Addr(), "pubIp", pubIp)
			f.Src = netip.AddrPortFrom(pubIp, f.Src.Port())
		}
	}

	slog.Debug("sending firefly", "hash", flowHash, "state", f.State)
	if err := b.buildAndSendFirefly(f, nil); err != nil {
		slog.Error("error sending start firefly", "hash", flowHash, "err", err)
	}

	return usageChan
}

func (b *FireflyBackend) FlowEnd(f types.FlowID, flowHash uint64, usageChan chan types.FinalFlowInfo) {
	slog.Debug("stop serving flow", "hash", flowHash, "backend", b.String())

	var finalFlowInfo *types.FinalFlowInfo = nil
	if usageChan != nil {
		slog.Debug("waiting to receive usage info for up to 180 seconds", "hash", flowHash)
		select {
		case fi := <-usageChan:
			slog.Debug("got usage info", "hash", flowHash,
				"sent", finalFlowInfo.Sent, "received", finalFlowInfo.Received, "rtt", finalFlowInfo.RttMs)
			finalFlowInfo = &fi
			break
		case <-time.Tick(time.Duration(180 * time.Second)):
			slog.Debug("180 seconds elapsed, bailing", "hash", flowHash)
			break
		}
	}

	slog.Debug("sending firefly", "hash", flowHash, "state", f.State)
	if err := b.buildAndSendFirefly(f, finalFlowInfo); err != nil {
		slog.Error("error sending end firefly", "hash", flowHash, "err", err)
	}
}

func (b *FireflyBackend) Cleanup() error {
	slog.Debug("cleaning up the firefly backend")

	var err error = nil
	if b.SendToCollector {
		if e := b.collectorConn.Close(); e != nil {
			err = fmt.Errorf("error closing UDP socket: %w", e)
		}
	}

	return err
}
