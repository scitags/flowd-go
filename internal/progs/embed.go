//go:build ebpf

package progs

import "embed"

//go:embed marker/*.o
//go:embed enricher/*.o
//go:embed watcher/*.o
var ebpfPrograms embed.FS

// GetMarkerProgram will return an embedded eBPF program carrying
// out IPv6 header marking based on the provided path. This path
// is assumed to be provided in the context of the marker/
// subdirectory so as to decouple the progs' package structure
// from the outside.
func GetMarkerProgram(path string) ([]byte, error) {
	return ebpfPrograms.ReadFile("marker/" + path)
}

// GetEnricherProgram will return an embedded eBPF program carrying
// out TCP data acquisition based on the provided path. This path
// is assumed to be provided in the context of the enricher/
// subdirectory so as to decouple the progs' package structure
// from the outside.
func GetEnricherProgram(path string) ([]byte, error) {
	return ebpfPrograms.ReadFile("enricher/" + path)
}

// GetWatcherProgram will return an embedded eBPF program carrying
// monitoring of connections to generate flowIDs.
func GetWatcherProgram(path string) ([]byte, error) {
	return ebpfPrograms.ReadFile("watcher/" + path)
}
