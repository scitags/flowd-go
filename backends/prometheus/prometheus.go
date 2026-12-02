package prometheus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/scitags/flowd-go/types"
)

var logger *slog.Logger

type PrometheusBackend struct {
	Config

	m       *metrics
	servers []*http.Server
}

func (b *PrometheusBackend) String() string {
	return "Prometheus"
}

func NewPrometheusBackend(c *Config) (*PrometheusBackend, error) {
	if c.Log {
		logger = slog.Default().With("t", "prometheus")
	} else {
		logger = slog.New(slog.DiscardHandler)
	}

	logger.Debug("initialising the prometheus backend")

	b := PrometheusBackend{Config: *c}

	// Create a non-global registry.
	reg := prometheus.NewRegistry()

	b.m = newMetrics()

	if err := b.m.register(reg); err != nil {
		return nil, fmt.Errorf("error registering the metrics: %v", err)
	}

	handler := http.NewServeMux()
	handler.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{Registry: reg}))

	b.servers = append(b.servers, &http.Server{
		Addr:    fmt.Sprintf("%s:%d", b.BindAddress, b.Port),
		Handler: handler,
	})

	slog.Debug("starting servers")
	for _, server := range b.servers {
		go func() {
			if err := server.ListenAndServe(); err != nil {
				slog.Info("stopped listening", "err", err)
			}
		}()
	}

	return &b, nil
}

func (b *PrometheusBackend) FlowStart(f types.FlowID, flowHash uint64, fic <-chan *types.FlowInfo) chan types.FinalFlowInfo {
	slog.Debug("start serving flow", "hash", flowHash, "backend", b.String())
	go b.periodicUpdate(f, fic)
	return nil
}

func (b *PrometheusBackend) FlowEnd(f types.FlowID, flowHash uint64, usageChan chan types.FinalFlowInfo) {
	slog.Debug("stop serving flow", "hash", flowHash, "backend", b.String())
}

func (b *PrometheusBackend) Cleanup() error {
	logger.Debug("cleaning up the prometheus backend")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var errs error
	for _, server := range b.servers {
		if err := server.Shutdown(ctx); err != nil {
			errs = errors.Join(err)
		}
	}

	return errs
}

func (b *PrometheusBackend) periodicUpdate(f types.FlowID, fic <-chan *types.FlowInfo) {
	logger.Debug("starting periodic prometheus goroutine", "flowID", f)

	labels := b.m.newLabels(f)

	for fi := range fic {
		b.m.update(labels, fi)
	}

	logger.Debug("removing metrics", "flowID", f)
	b.m.delete(labels)

	logger.Debug("exiting periodic prometheus goroutine", "flowID", f)
}
