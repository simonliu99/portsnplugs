// The synthetic peer records only decoded protocol events, never datagrams or authenticators.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"log"
	"net"
	"os"
	"sync"

	"github.com/bougou/go-ipmi/pkg/bmc"
	"github.com/bougou/go-ipmi/pkg/hal/mock"
	"github.com/bougou/go-ipmi/pkg/handlers"
	"github.com/bougou/go-ipmi/pkg/server"
	"github.com/bougou/go-ipmi/pkg/types"
)

type recorder struct {
	*net.UDPConn
	mu sync.Mutex
}

func (r *recorder) event(fields map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := json.NewEncoder(os.Stdout).Encode(fields); err != nil {
		log.Fatal(err)
	}
}

func (r *recorder) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, addr, err := r.UDPConn.ReadFrom(buf)
	if err == nil {
		r.packet("request", buf[:n])
	}
	return n, addr, err
}

func (r *recorder) WriteTo(buf []byte, addr net.Addr) (int, error) {
	r.packet("response", buf)
	return r.UDPConn.WriteTo(buf, addr)
}

func (r *recorder) packet(direction string, p []byte) {
	if len(p) < 5 {
		r.event(map[string]any{"event": "envelope", "direction": direction, "kind": "truncated"})
		return
	}
	if p[4] != 6 {
		r.event(map[string]any{"event": "envelope", "direction": direction, "kind": "legacy", "auth_type": p[4]})
		return
	}
	if len(p) < 16 {
		r.event(map[string]any{"event": "envelope", "direction": direction, "kind": "truncated"})
		return
	}
	kind := p[5] & 0x3f
	fields := map[string]any{"event": "envelope", "direction": direction, "kind": kind,
		"encrypted": p[5]&0x80 != 0, "authenticated": p[5]&0x40 != 0,
		"session": binary.LittleEndian.Uint32(p[6:10])}
	data := p[16:]
	switch {
	case kind == 0x10 && len(data) == 32:
		fields["maximum"] = data[1]
		fields["console"] = binary.LittleEndian.Uint32(data[4:8])
		fields["algorithms"] = []int{int(data[12]), int(data[20]), int(data[28])}
	case kind == 0x11 && len(data) == 36:
		fields["maximum"] = data[2]
		fields["console"] = binary.LittleEndian.Uint32(data[4:8])
		fields["managed"] = binary.LittleEndian.Uint32(data[8:12])
		fields["algorithms"] = []int{int(data[16]), int(data[24]), int(data[32])}
	case kind == 0x12 && len(data) >= 28:
		fields["managed"] = binary.LittleEndian.Uint32(data[4:8])
		fields["role"] = data[24]
	case kind == 0x14 && len(data) >= 8:
		fields["managed"] = binary.LittleEndian.Uint32(data[4:8])
	case (kind == 0x13 || kind == 0x15) && len(data) >= 8:
		fields["console"] = binary.LittleEndian.Uint32(data[4:8])
		fields["status"] = data[1]
	}
	r.event(fields)
}

func (r *recorder) recordCommand(next handlers.Handler) handlers.Handler {
	return handlers.HandlerFunc(func(ctx context.Context, h *handlers.HandlerContext, data []byte) ([]byte, types.CompletionCode, error) {
		fields := map[string]any{"event": "command", "netfn": h.Command.NetFn, "command": h.Command.ID,
			"data_length": len(data)}
		if h.Session != nil {
			fields["session"] = h.Session.BMCID
		}
		if h.Command == types.CommandSetSessionPrivilegeLevel && len(data) == 1 {
			fields["requested"] = data[0]
		}
		if h.Command == types.CommandCloseSession && len(data) == 4 {
			fields["closed"] = binary.LittleEndian.Uint32(data)
		}
		out, cc, err := next.Handle(ctx, h, data)
		if h.Session != nil {
			fields["effective"] = h.Session.PrivilegeLevel
		}
		fields["completion"] = cc
		r.event(fields)
		return out, cc, err
	})
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "synthetic UDP listener")
	ready := flag.String("ready-file", "", "optional file created when the synthetic socket is bound")
	check := flag.String("check-ready", "", "verify the synthetic peer's readiness file exists")
	flag.Parse()
	if *check != "" {
		if _, err := os.Stat(*check); err != nil {
			log.Fatal(err)
		}
		return
	}
	addr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		log.Fatal(err)
	}
	r := &recorder{UDPConn: conn}
	guid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	b := bmc.New(bmc.DeviceInfo{DeviceID: 1, IPMIVersion: 0x20}, guid, mock.New())
	if _, err := b.Users.Add(2, "fixture-reader"); err != nil {
		log.Fatal(err)
	}
	if err := b.Users.Update(2, func(user *bmc.User) error {
		user.SetPassword([]byte("synthetic-ipmi-17"))
		user.Enabled = true
		user.ChannelAccess[1] = bmc.UserChannelAccess{MaxPrivilege: bmc.PrivilegeLevelUser, Enabled: true}
		return nil
	}); err != nil {
		log.Fatal(err)
	}
	registry := handlers.NewRegistry()
	registry.Use(r.recordCommand)
	handlers.RegisterSessionHandlers(registry)
	handlers.RegisterChassisHandlers(registry)
	peer := server.NewServer(b, r, server.WithHandlerRegistry(registry),
		server.WithCipherSuites([]types.CipherSuiteID{17}), server.WithV15Disabled())
	if *ready != "" {
		if err := os.WriteFile(*ready, []byte("ready\n"), 0o600); err != nil {
			log.Fatal(err)
		}
	}
	r.event(map[string]any{"event": "ready", "port": conn.LocalAddr().(*net.UDPAddr).Port})
	if err := peer.Serve(context.Background()); err != nil {
		log.Fatal(err)
	}
}
