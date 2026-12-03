package diag

import (
	"fmt"
	"log/slog"

	"golang.org/x/sys/unix"

	"github.com/florianl/go-diag"
	"github.com/josharian/native"

	"github.com/scitags/flowd-go/types"
)

// Constants INET_DIAG_* allow us to populate the Ext bitmap in sock_diag(7) requests
// to signal the information we want to read back. These have been pulled from [0].
// Note that we can only set these 8 options given the Ext field is 1 byte long!
// On [0] one can find several more constants that are considered only when dumping
// all socket statistics instead of when requesting information for a particular one.
//
// 0: https://elixir.bootlin.com/linux/v5.14/source/include/uapi/linux/inet_diag.h#L142
const (
	INET_DIAG_NONE uint8 = iota
	INET_DIAG_MEMINFO
	INET_DIAG_INFO
	INET_DIAG_VEGASINFO
	INET_DIAG_CONG
	INET_DIAG_TOS
	INET_DIAG_TCLASS
	INET_DIAG_SKMEMINFO
	INET_DIAG_SHUTDOWN
)

func htons(in uint16) uint16 {
	if !native.IsBigEndian {
		return uint16((in&0xFF)<<8) | uint16((in>>8)&0xFF)
	}
	return in
}

type Client struct {
	nl *diag.Diag
}

func DialDiag() (*Client, error) {
	nl, err := diag.Open(&diag.Config{})
	if err != nil {
		return nil, fmt.Errorf("could not open netlink socket: %w", err)
	}

	return &Client{nl: nl}, nil
}

func (c *Client) Close() error {
	return c.nl.Close()
}

func (c *Client) GetFinalFlowInfo(f types.FlowID) []types.FlowInfo {
	slog.Debug("making diag request", "hash", types.HashFlowID(f), "family", f.Family, "sport", htons(f.Src.Port()), "dport", htons(f.Dst.Port()))

	res, err := c.nl.NetDump(&diag.NetOption{
		Family:   uint8(f.Family),
		Protocol: unix.IPPROTO_TCP,
		Ext: 1<<(INET_DIAG_MEMINFO-1) |
			1<<(INET_DIAG_INFO-1) |
			1<<(INET_DIAG_VEGASINFO-1) |
			1<<(INET_DIAG_CONG-1) |
			1<<(INET_DIAG_TOS-1) |
			1<<(INET_DIAG_TCLASS-1) |
			1<<(INET_DIAG_SKMEMINFO-1) |
			1<<(INET_DIAG_SHUTDOWN-1),
		State: types.TCP_ALL_FLAGS & ^(1 << uint(types.TCP_LISTEN)),
		ID: diag.SockID{
			// As seen on [0], there are no mentions to r->id.idiag_src or r->id.idiag_dst so it looks like
			// filtering on IP addresses has no effect whatsoever. The same goes for interfaces and cookies.
			// On the other hand, if looking for a single socket these seem to be taken into account [1].
			// 0: https://elixir.bootlin.com/linux/v6.12.4/source/net/ipv4/inet_diag.c#L1019
			// 1: https://elixir.bootlin.com/linux/v6.12.4/source/net/ipv4/inet_diag.c#L519
			SPort: htons(f.Src.Port()),
			DPort: htons(f.Dst.Port()),
		},
	})
	if err != nil {
		slog.Warn("error getting TCP information", "err", err)
		return nil
	}

	if len(res) == 0 {
		slog.Warn("got no netlink information back")
		return nil
	}

	fis := []types.FlowInfo{}

	for _, r := range res {
		fis = append(fis, inetDiagToFlowInfo(r))
	}

	return fis
}

func inetDiagToFlowInfo(no diag.NetObject) types.FlowInfo {
	fi := types.FlowInfo{
		Socket: &types.Socket{
			Family:  no.Family,
			State:   no.State,
			Timer:   no.Timer,
			Retrans: no.Retrans,
			ID: types.SockID{
				SPort:  no.ID.SPort,
				DPort:  no.ID.DPort,
				Src:    no.ID.Src,
				Dst:    no.ID.Dst,
				If:     no.ID.If,
				Cookie: no.ID.Cookie,
			},
			Expires: no.Expires,
			RQueue:  no.RQueue,
			WQueue:  no.WQueue,
			UID:     no.UID,
			INode:   no.INode,
		},
	}

	if no.TcpInfo != nil {
		fi.TCPInfo = &types.TCPInfo{
			State:                     no.TcpInfo.State,
			Ca_state:                  no.TcpInfo.CaState,
			Retransmits:               no.TcpInfo.Retransmits,
			Probes:                    no.TcpInfo.Probes,
			Backoff:                   no.TcpInfo.Backoff,
			Options:                   no.TcpInfo.Options,
			Snd_wscale:                (no.TcpInfo.Wscale & 0xF0) >> 4,
			Rcv_wscale:                no.TcpInfo.Wscale & 0x0F,
			Delivery_rate_app_limited: no.TcpInfo.ClientInfo & 0x1,
			Fastopen_client_fail:      (no.TcpInfo.ClientInfo & 0x2) >> 1,

			Rto:     no.TcpInfo.Rto,
			Ato:     no.TcpInfo.Ato,
			Snd_mss: no.TcpInfo.SndMss,
			Rcv_mss: no.TcpInfo.RcvMss,

			Unacked: no.TcpInfo.Unacked,
			Sacked:  no.TcpInfo.Sacked,
			Lost:    no.TcpInfo.Lost,
			Retrans: no.TcpInfo.Retrans,
			Fackets: no.TcpInfo.Fackets,

			Last_data_sent: no.TcpInfo.LastDataSent,
			Last_ack_sent:  no.TcpInfo.LastAckSent,
			Last_data_recv: no.TcpInfo.LastDataRecv,
			Last_ack_recv:  no.TcpInfo.LastAckRecv,

			Pmtu:         no.TcpInfo.Pmtu,
			Rcv_ssthresh: no.TcpInfo.RcvSsthresh,
			Rtt:          no.TcpInfo.Rtt,
			Rttvar:       no.TcpInfo.Rttvar,
			Snd_ssthresh: no.TcpInfo.SndSsthresh,
			Snd_cwnd:     no.TcpInfo.SndCwnd,
			Advmss:       no.TcpInfo.Advmss,
			Reordering:   no.TcpInfo.Reordering,

			Rcv_rtt:   no.TcpInfo.RcvRtt,
			Rcv_space: no.TcpInfo.RcvSpace,

			Total_retrans: no.TcpInfo.RotalRetrans,

			Pacing_rate:     no.TcpInfo.PacingRate,
			Max_pacing_rate: no.TcpInfo.MaxPacingRate,
			Bytes_acked:     no.TcpInfo.BytesAcked,
			Bytes_received:  no.TcpInfo.BytesReceived,
			Segs_out:        no.TcpInfo.SegsOut,
			Segs_in:         no.TcpInfo.SegsIn,

			Notsent_bytes: no.TcpInfo.NotsentBytes,
			Min_rtt:       no.TcpInfo.MinRtt,
			Data_segs_in:  no.TcpInfo.DataSegsIn,
			Data_segs_out: no.TcpInfo.DataSegsOut,

			Delivery_rate: no.TcpInfo.DeliveryRate,

			Busy_time:      no.TcpInfo.BusyTime,
			Rwnd_limited:   no.TcpInfo.RwndLimited,
			Sndbuf_limited: no.TcpInfo.SndbufLimited,

			Delivered:    no.TcpInfo.Delivered,
			Delivered_ce: no.TcpInfo.DeliveredCe,

			Bytes_sent:    no.TcpInfo.BytesSent,
			Bytes_retrans: no.TcpInfo.BytesRetrans,
			Dsack_dups:    no.TcpInfo.DsackDups,
			Reord_seen:    no.TcpInfo.ReordSeen,

			Rcv_ooopack: no.TcpInfo.RcvOoopack,
			Snd_wnd:     no.TcpInfo.SndWnd,
		}
	}

	if no.Cong != nil {
		fi.Cong = &types.Cong{
			Algorithm: *no.Cong,
		}
	}

	if no.BBRInfo != nil {
		fi.BBRInfo = &types.TCPBBRInfo{
			BBRBW:         uint64(no.BBRInfo.BwHi)<<32 | uint64(no.BBRInfo.BwLo),
			BBRMinRTT:     no.BBRInfo.MinRTT,
			BBRPacingGain: no.BBRInfo.PacingGain,
			BBRCwndGain:   no.BBRInfo.CwndGaing,
		}
	}

	if no.TOS != nil {
		fi.TOS = &types.TOS{
			TOS: *no.TOS,
		}
	}

	if no.MemInfo != nil {
		fi.MemInfo = &types.MemInfo{
			RMem: no.MemInfo.RMem,
			WMem: no.MemInfo.WMem,
			FMem: no.MemInfo.FMem,
			TMem: no.MemInfo.TMem,
		}
	}

	if no.SkMemInfo != nil {
		fi.SkMemInfo = &types.SkMemInfo{
			RMemAlloc:  no.SkMemInfo.RMemAlloc,
			RcvBuff:    no.SkMemInfo.RcvBuff,
			WMemAlloc:  no.SkMemInfo.WMemAlloc,
			SndBuff:    no.SkMemInfo.SndBuff,
			FwdAlloc:   no.SkMemInfo.FwdAlloc,
			WMemQueued: no.SkMemInfo.WMemQueued,
			OptMem:     no.SkMemInfo.OptMem,
			Backlog:    no.SkMemInfo.Backlog,
			Drops:      no.SkMemInfo.Drops,
		}
	}

	if no.VegasInfo != nil {
		fi.VegasInfo = &types.VegasInfo{
			Enabled:  no.VegasInfo.Enabled,
			RTTCount: no.VegasInfo.RttCnt,
			RTT:      no.VegasInfo.Rtt,
			MinRTT:   no.VegasInfo.MinRtt,
		}
	}

	if no.DCTCPInfo != nil {
		fi.DCTCPInfo = &types.DCTCPInfo{
			Enabled: no.DCTCPInfo.Enabeld,
			CEState: no.DCTCPInfo.CeState,
			Alpha:   no.DCTCPInfo.Alpha,
			ABEcn:   no.DCTCPInfo.AbECN,
			ABTot:   no.DCTCPInfo.AbTot,
		}
	}

	return fi
}
