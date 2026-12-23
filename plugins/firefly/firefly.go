package firefly

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	glowdTypes "github.com/scitags/flowd-go/types"
)

// TODO: check if flowdId.SrcIp belongs to a local interface before pushing the flowdId to the backends! See https://github.com/dCache/dcache/issues/8312

type FireflyPlugin struct {
	Config

	listener   *net.UDPConn
	forwarders []*net.UDPConn

	localAddresses map[netip.Addr]struct{}
}

func (p *FireflyPlugin) String() string {
	return "firefly"
}

func NewFireflyPlugin(c *Config) (*FireflyPlugin, error) {
	p := FireflyPlugin{Config: *c, localAddresses: make(map[netip.Addr]struct{})}

	slog.Debug("initialising the firefly plugin")
	if p.BufferSize < minRecvBufferSize {
		return nil, fmt.Errorf("UDP receive buffer size (%d) is too small, make it at least 2048 bytes", p.BufferSize)
	}

	bindAddr := net.ParseIP(p.BindAddress)
	if bindAddr == nil {
		return nil, fmt.Errorf("invalid IP address %q specified", p.BindAddress)
	}

	slog.Debug("creating listener", "ip", bindAddr, "port", int(p.BindPort))
	listener, err := net.ListenUDP("udp", &net.UDPAddr{
		IP:   bindAddr,
		Port: int(p.BindPort),
	})
	if err != nil {
		return nil, fmt.Errorf("error setting up the UDP listener: %w", err)
	}

	p.listener = listener

	// Set up outbound UDP connections for each firefly receiver.
	for _, receiver := range p.FireflyReceivers {
		dstAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", receiver.Address, receiver.Port))
		if err != nil {
			return nil, fmt.Errorf("error resolving firefly receiver %q:%d: %w", receiver.Address, receiver.Port, err)
		}

		conn, err := net.DialUDP("udp", nil, dstAddr)
		if err != nil {
			return nil, fmt.Errorf("error creating forwarder to firefly receiver %q:%d: %w", receiver.Address, receiver.Port, err)
		}

		slog.Debug("forwarding fireflies to receiver", "address", receiver.Address, "port", receiver.Port)
		p.forwarders = append(p.forwarders, conn)
	}

	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("error discovering local interfaces: %w", err)
	}

	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("error discovering addresses for %q: %w", iface.Name, err)
		}

		for _, addr := range addrs {
			cidr, err := netip.ParsePrefix(addr.String())
			if err != nil {
				slog.Warn("error parsing address, skipping", "err", err, "addr", addr.String())

			}
			slog.Debug("adding local address", "addr", cidr.Addr())
			p.localAddresses[cidr.Addr()] = struct{}{}
		}
	}
	slog.Debug("built local address map", "localAddresses", p.localAddresses)

	return &p, nil
}

func (p *FireflyPlugin) Run(done <-chan struct{}, outChan chan<- glowdTypes.FlowID) {
	slog.Debug("running the firefly plugin")

	for {
		select {
		case <-done:
			slog.Debug("cleanly exiting the firefly plugin")
			return
		default:
			recvBuffer := make([]byte, p.BufferSize)

			if p.Deadline > 0 {
				p.listener.SetDeadline(time.Now().Add(time.Duration(p.Deadline) * time.Second))
			}

			slog.Debug("listening for fireflies...")
			// Look into leveraging SO_REUSEPORT!
			n, addr, err := p.listener.ReadFromUDP(recvBuffer)
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					slog.Debug("deadline exceeded...")
					continue
				}
				slog.Error("error reading from UDP", "err", err)
				continue
			}
			slog.Debug("read data", "n", n, "from", *addr)

			rawFirefly := recvBuffer[:n]

			slog.Debug("raw firefly", "raw", rawFirefly)

			// Forward the raw datagram to all configured firefly receivers.
			for _, fwd := range p.forwarders {
				go func(conn *net.UDPConn, data []byte) {
					slog.Debug("forwarding firefly to receiver", "dst", conn.RemoteAddr())

					if _, err := conn.Write(data); err != nil {
						slog.Error("error forwarding firefly to receiver", "dst", conn.RemoteAddr(), "err", err)
					}
				}(fwd, rawFirefly)
			}

			// Extract the FlowID from the incoming firefly
			go func(raw []byte) {
				slog.Debug("serving an incoming UDP firefly")

				auxFirefly := glowdTypes.SlimFirefly{}
				if err := auxFirefly.Parse(raw); err != nil {
					slog.Error("couldn't parse the incoming firefly", "err", err,
						"hasSyslogHeader", p.HasSyslogHeader)
					return
				}

				if _, ok := p.localAddresses[auxFirefly.FlowID.Dst.Addr()]; ok {
					slog.Debug("dst address is local, swapping flow's source and destination")
					auxFirefly.FlowID.Src, auxFirefly.FlowID.Dst = auxFirefly.FlowID.Dst, auxFirefly.FlowID.Src
				}

				// Bail if the source is not a local address
				srcAddr := auxFirefly.FlowID.Src.Addr()
				_, ok := p.localAddresses[srcAddr]
				if !ok {
					slog.Debug("firefly doesn't reflect a local transfer, skipping", "srcAddr", srcAddr)
					return
				}

				outChan <- auxFirefly.FlowID
			}(rawFirefly)
		}
	}
}

func (p *FireflyPlugin) Cleanup() error {
	slog.Debug("cleaning up the firefly plugin")

	// Close all firefly receiver connections.
	for _, fwd := range p.forwarders {
		if err := fwd.Close(); err != nil {
			slog.Error("error closing firefly forwarder connection", "dst", fwd.RemoteAddr(), "err", err)
		}
	}

	if err := p.listener.Close(); err != nil {
		slog.Error("error closing the UDP listener", "err", err)
	}
	return nil
}
