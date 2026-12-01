package firefly

import (
	"log/slog"
	"time"

	"github.com/scitags/flowd-go/types"
)

func (b *FireflyBackend) periodicFFs(f types.FlowID, fic <-chan *types.FlowInfo) {
	slog.Debug("starting periodic firefly goroutine", "flowID", f)
	ff := types.Firefly{}
	f.State = types.ONGOING

	for fi := range fic {
		fi.Mode = b.EnrichmentMode

		ff = types.NewFirefly(f, fi, nil)

		payload, err := ff.Payload(b.PrependSyslog)
		if err != nil {
			slog.Error("error building periodic firefly", "err", err)
			continue
		}

		if err := b.sendFirefly(f, payload); err != nil {
			slog.Error("error sending periodic firefly", "err", err)
		}
	}

	slog.Debug("exiting periodic firefly goroutine", "flowID", f)
}

func (b *FireflyBackend) endEvent(fic <-chan *types.FlowInfo, uc chan types.FlowUsage, flowHash uint64) {
	// Cleanup on exit
	defer close(uc)

	for fi := range fic {
		slog.Debug("got tcp event on endEvent", "hash", flowHash, "state", types.State(fi.NewState))

		// Wait for fic closure for cleanup!
		if types.State(fi.NewState) == types.TCP_CLOSE {
			slog.Debug("waiting for up to 180 seconds to send usage info", "hash", flowHash)
			select {
			case uc <- types.FlowUsage{Sent: fi.TCPInfo.Bytes_sent, Received: fi.TCPInfo.Bytes_received}:

			// Give the backend 180 seconds to catch up
			case <-time.Tick(180 * time.Second):
				slog.Debug("180 seconds elapse, bailing", "hash", flowHash)
			}
		}
	}
}
