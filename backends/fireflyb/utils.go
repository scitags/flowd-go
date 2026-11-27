package fireflyb

import (
	"fmt"
	"net"
	"strings"

	"github.com/scitags/flowd-go/types"
)

// Function parseCollectorAddress handles the specified collector address
// and provides an address suitable for net.Dial.
func parseCollectorAddress(rawAddress string, port int) string {
	// This address format is suitable both for hostnames and raw IPv4 addresses.
	addressFmt := "%s:%d"

	// If we got an IPv6 address...
	if pIP := net.ParseIP(rawAddress); pIP != nil && strings.Contains(rawAddress, ":") {
		addressFmt = "[%s]:%d"
	}

	return fmt.Sprintf(addressFmt, rawAddress, port)
}

// Method buildAndSendFirefly is a convenience wrapper around methods buildFirefly and
// sendFirefly to reduce code duplication at call sites.
func (b *FireflyBackend) buildAndSendFirefly(f types.FlowID, usage *types.FlowUsage) error {
	payload, err := b.buildFirefly(f, usage)
	if err != nil {
		return fmt.Errorf("error building firefly: %w", err)
	}

	if err := b.sendFirefly(f, payload); err != nil {
		return fmt.Errorf("error sending firefly: %w", err)
	}

	return nil
}

// Method buildFirefly encodes the provided flowID and usage information into a firefly's payload.
func (b *FireflyBackend) buildFirefly(flowID types.FlowID, usage *types.FlowUsage) ([]byte, error) {
	ff := types.NewFirefly(flowID, nil, nil, usage)
	payload, err := ff.Payload(b.PrependSyslog)
	if err != nil {
		return nil, err
	}
	return payload, nil
}
