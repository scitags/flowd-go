//go:build linux && ebpf

package enricher

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func init() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		AddSource: true,
		Level:     slog.LevelDebug,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			// Remove time.
			if a.Key == slog.TimeKey && len(groups) == 0 {
				return slog.Attr{}
			}
			// Remove the directory from the source's filename.
			if a.Key == slog.SourceKey {
				source := a.Value.Any().(*slog.Source)
				source.File = filepath.Base(source.File)
			}
			return a
		},
	}))
	slog.SetDefault(logger)
}

func TestGetCgroupInfo(t *testing.T) {
	path, err := GetCgroupInfo()
	if err != nil {
		t.Errorf("error getting cgroup info: %v\n", err)
	}
	fmt.Printf("running on cgroup %s\n", path)
}
