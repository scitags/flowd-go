package main

import (
	"log/slog"

	"github.com/scitags/flowd-go/enricher"
	"github.com/scitags/flowd-go/types"
)

// Function createEnricher will simply initialise the enricher based
// on the provided configuration.
func createEnricher(c *Config) (*enricher.Enricher, error) {
	if c.Enricher == nil {
		return nil, nil
	}
	return enricher.NewEnricher(c.Enricher)
}

// Function cleanupEnricher will dismantle the enricher.
func cleanupEnricher(e *enricher.Enricher) {
	if e == nil {
		return
	}
	if err := e.Cleanup(); err != nil {
		slog.Warn("error cleaning up enricher", "err", err)
	}
}

// Function broadcastEnrichment broadcasts enrichment information to the various available
// backends. Information is received through a single sourceChannel and is then
// dispatched to the dispatchChannels. This allows for the independent treatment
// of the flow information by the various backends. Given the concurrent nature of
// the design, it's paramount that:
//
//  1. Once a source channel is closed **every** associated dispatch channel is closed as well.
//
//  2. Every backend should read its associated dispatch channel even if it is not
//     leveraging the information for anything. This greatly simplifies setting up the
//     broadcast infrastructure, but requires that we be careful to avoid blocking when
//     sending information on each dispatch channel.
//
// WARN: this function is a (potential) offender when it comes to deadlocks!
func broadcastEnrichment(sourceChannel <-chan any, dispatchChannels []chan *types.FlowInfo, hash uint64) {
	slog.Debug("starting enrichment broadcast", "hash", hash)
	for {
		fii, ok := <-sourceChannel

		slog.Debug("got flow information to broadcast", "hash", hash)

		// If the source channel is closed, tear receivers down
		if !ok {
			slog.Debug("beginning tear down of enrichment broadcast", "hash", hash)

			for _, c := range dispatchChannels {
				slog.Debug("closing enrichment broadcast channel", "hash", hash)
				close(c)
			}

			slog.Debug("stopping enrichment broadcast", "hash", hash)
			return
		}

		fi, ok := fii.(*types.FlowInfo)
		if !ok {
			slog.Warn("error casting any to *types.FlowInfo", "hash", hash)
			continue
		}

		// Send the flow information to all receivers
		for _, c := range dispatchChannels {
			slog.Debug("broadcasting flow information", "hash", hash)
			c <- fi
		}
	}
}
