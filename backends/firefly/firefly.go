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

	flowCache types.FlowCache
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

	b.flowCache = *types.NewFlowCache(100)

	return &b, nil
}

func (b *FireflyBackend) Run(done <-chan struct{}, inChan <-chan types.FlowID) {
	slog.Debug("running the firefly backend")

	for {
		select {
		case flowID, ok := <-inChan:
			if !ok {
				slog.Warn("somebody closed the input channel!")
				return
			}

			flowHash := types.HashFlowID(flowID)

			slog.Debug("handling flowID", "flowID.Src", flowID.Src, "flowID.Dst", flowID.Dst, "flowHash", flowHash)

			// Rewrite private source IP address
			if len(b.pubIpMap) > 0 {
				pubIp, ok := b.pubIpMap[flowID.Src.Addr()]
				if ok {
					slog.Debug("rewriting private ip", "flowHash", flowHash, "privIp", flowID.Src.Addr(), "pubIp", pubIp)
					flowID.Src = netip.AddrPortFrom(pubIp, flowID.Src.Port())
				}
			}

			// Insert the times before doing anything else
			switch flowID.State {
			case types.START:
				slog.Debug("inserting flowID into cache", "flowHash", flowHash)
				cacheEntry, ok := b.flowCache.Insert(flowHash)
				if ok {
					slog.Warn("flowID was already in cache", "flowHash", flowHash)
					continue
				}
				go b.serveFlow(cacheEntry.C, flowID)

			case types.END:
				slog.Debug("got an end flowID", "flowHash", flowHash)
				if !b.flowCache.Send(flowHash, &flowID) {
					slog.Debug("flow not present in cache, ignoring", "flowHash", flowHash)
					continue
				}
			default:
				slog.Warn("received flowID with wrong state", "flowHash", flowHash, "state", flowID.State)
			}

		case <-done:
			slog.Debug("cleanly exiting the firefly backend")
			return
		}
	}
}

func (b *FireflyBackend) serveFlow(fc <-chan any, startFlowID types.FlowID) {
	// Correlate every log message with the flow hash
	startFlowIDHash := types.HashFlowID(startFlowID)

	// No matter where we return, remove the flow from the cache!
	defer b.flowCache.Remove(startFlowIDHash)

	slog.Debug("started flow-serving goroutine", "flowHash", startFlowIDHash)

	var usageChan chan types.FlowUsage = nil
	if b.Enrich && startFlowID.FlowInfoChan != nil {
		if b.OnlyEnd {
			slog.Debug("starting endEvent goroutine", "flowHash", startFlowIDHash)
			usageChan = make(chan types.FlowUsage)
			go b.endEvent(startFlowID.FlowInfoChan, usageChan)
		} else {
			slog.Debug("starting periodicFFs goroutine", "flowHash", startFlowIDHash)
			go b.periodicFFs(startFlowID)
		}
	}

	if err := b.buildAndSendFirefly(startFlowID, nil); err != nil {
		slog.Error("error sending start firefly", "flowHash", startFlowIDHash, "err", err)
	}

	select {
	case endFlowID := <-fc:
		slog.Debug("got end flowID", "flowHash", startFlowIDHash, "flowID", endFlowID)

		var usage *types.FlowUsage = nil
		if usageChan != nil {
			slog.Debug("waiting for usage info for up to 30 seconds...", "flowHash", startFlowIDHash)
			select {
			case fi := <-usageChan:
				slog.Debug("got usage info", "flowHash", startFlowIDHash, "sent", fi.Sent, "received", fi.Received)
				usage = &fi
				break
			case <-time.Tick(time.Duration(30 * time.Second)):
				slog.Debug("30 seconds elapsed, bailing", "flowHash", startFlowIDHash)
				break
			}
		}
		endFlowIDAux, ok := endFlowID.(*types.FlowID)
		if !ok {
			slog.Warn("cannot cast any to flowID", "hash", startFlowIDHash)
			return
		}
		if err := b.buildAndSendFirefly(*endFlowIDAux, usage); err != nil {
			slog.Error("error sending end firefly", "flowHash", startFlowIDHash, "err", err)
		}
		return

	// This flowID is stale...
	case <-time.Tick(b.StaleThreshold):
		slog.Debug("flow's stale", "flowHash", startFlowIDHash)
		if b.SendStaleFirefly {
			slog.Debug("sending stale firefly", "flowHash", startFlowIDHash)
			startFlowID.State = types.END
			startFlowID.EndTs = time.Now()

			if err := b.buildAndSendFirefly(startFlowID, nil); err != nil {
				slog.Error("error sending stale firefly", "flowHash", startFlowIDHash, "err", err)
			}
		}
		return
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
