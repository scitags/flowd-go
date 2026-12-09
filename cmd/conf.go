package main

import (
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/goccy/go-yaml"
	fireflyBackend "github.com/scitags/flowd-go/backends/firefly"
	"github.com/scitags/flowd-go/backends/marker"
	"github.com/scitags/flowd-go/backends/prometheus"
	"github.com/scitags/flowd-go/enricher"
	"github.com/scitags/flowd-go/plugins/api"
	fireflyPlugin "github.com/scitags/flowd-go/plugins/firefly"
	"github.com/scitags/flowd-go/plugins/iperf3"
	"github.com/scitags/flowd-go/plugins/np"
	"github.com/scitags/flowd-go/plugins/perfsonar"
)

type Config struct {
	PidPath     string     `yaml:"pidPath"`
	WorkDir     string     `yaml:"workDir"`
	LogLevelRaw string     `yaml:"logLevel"`
	LogLevel    slog.Level `yaml:"-"`

	StaleThresholdRaw string        `yaml:"staleThreshold"`
	StaleThreshold    time.Duration `yaml:"-"`

	Plugins *struct {
		Np        *np.Config            `yaml:"namedPipe"`
		Firefly   *fireflyPlugin.Config `yaml:"firefly"`
		Api       *api.Config           `yaml:"api"`
		Perfsonar *perfsonar.Config     `yaml:"perfsonar"`
		Iperf3    *iperf3.Config        `yaml:"iperf3"`
	} `yaml:"plugins"`

	Backends *struct {
		Marker     *marker.Config         `yaml:"marker"`
		Firefly    *fireflyBackend.Config `yaml:"firefly"`
		Prometheus *prometheus.Config     `yaml:"prometheus"`
	} `yaml:"backends"`

	Enricher *enricher.Config `yaml:"enricher"`
}

func (c Config) String() string {
	m, err := yaml.MarshalWithOptions(c, yaml.Indent(2), yaml.IndentSequence(true))
	if err != nil {
		return "marshalling error..."
	}
	return string(m)
}

func (c *Config) UnmarshalYAML(b []byte) error {
	// Needed to break recursive calls into UnmarshalYAML
	type config Config

	def := &config{
		PidPath:        "/var/run/flowd-go.pid",
		WorkDir:        "/var/cache/flowd-go",
		LogLevel:       slog.LevelInfo,
		StaleThreshold: 1 * time.Hour,
	}

	if err := yaml.Unmarshal(b, def); err != nil {
		return err
	}

	if def.LogLevelRaw != "" {
		logLevel, ok := logLevelMap[def.LogLevelRaw]
		if !ok {
			return fmt.Errorf("wrong log level %q", def.LogLevelRaw)
		}
		def.LogLevel = logLevel
	}

	if def.StaleThresholdRaw != "" {
		p, err := time.ParseDuration(def.StaleThresholdRaw)
		if err != nil {
			return fmt.Errorf("error parsing stale threshold: %w", err)
		}

		if p < 0 {
			return fmt.Errorf("cannot specify a negative duration")
		}
		def.StaleThreshold = p
	}

	*c = Config(*def)

	return nil
}

// Are there any plugin-backend dependencies we should be aware of?
func pluginBackendDependencies(c *Config) {
	if c.Plugins == nil || c.Backends == nil {
		return
	}

	// If using the perfsonar plugin, override the marking strategy
	if c.Plugins.Perfsonar != nil {
		if c.Backends.Marker != nil {
			slog.Warn("overriding marking criteria to match all for the marker backend")
			c.Backends.Marker.MatchAll = true
		}
	}
}

func ReadConf(path string) (*Config, error) {
	r, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("error reading the configuration file: %w", err)
	}

	conf := Config{}
	if err := yaml.Unmarshal(r, &conf); err != nil {
		return nil, fmt.Errorf("error unmarshaling the configuration: %w", err)
	}

	pluginBackendDependencies(&conf)

	return &conf, nil
}
