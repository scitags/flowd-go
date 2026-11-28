package fireflyb

import (
	"fmt"
	"github.com/goccy/go-yaml"
	"github.com/scitags/flowd-go/internal/stun"
	"time"
)

type Config struct {
	DestinationPort uint16 `yaml:"destinationPort"`
	PrependSyslog   bool   `yaml:"prependSyslog"`

	SendToCollector  bool   `yaml:"sendToCollector"`
	CollectorAddress string `yaml:"collectorAddress"`
	CollectorPort    int    `yaml:"collectorPort"`

	Enrich         bool   `yaml:"enrich"`
	EnrichmentMode string `yaml:"enrichmentMode"`

	Stun *stun.Config `yaml:"stun"`

	// A time.ParseDuration-esque duration
	StaleThresholdRaw string        `yaml:"staleThreshold"`
	StaleThreshold    time.Duration `yaml:"-"`
	SendStaleFirefly  bool          `yaml:"sendStaleFirefly"`

	// Whether to skip periodic fireflies
	OnlyEnd bool `yaml:"-"`
}

func (c *Config) UnmarshalYAML(b []byte) error {
	// Needed to break recursive calls into UnmarshalYAML
	type config Config

	def := &config{
		DestinationPort: 10514,
		PrependSyslog:   true,

		SendToCollector:  false,
		CollectorAddress: "127.0.0.1",
		CollectorPort:    10514,

		Enrich:         false,
		EnrichmentMode: "lean",

		// Should be parsed automatically by time.ParseDuration...
		StaleThreshold:   1 * time.Hour,
		SendStaleFirefly: false,

		OnlyEnd: false,
	}

	if err := yaml.Unmarshal(b, def); err != nil {
		return err
	}

	// We'll skip periodic fireflies when running in usage mode
	def.OnlyEnd = def.EnrichmentMode == "usage"

	if def.StaleThresholdRaw != "" {
		p, err := time.ParseDuration(def.StaleThresholdRaw)
		if err != nil {
			return fmt.Errorf("error parsing stale threshold: %w", err)
		}
		def.StaleThreshold = p
	}

	*c = Config(*def)

	return nil
}
