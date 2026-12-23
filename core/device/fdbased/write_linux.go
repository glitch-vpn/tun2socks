package fdbased

import (
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type writeGate struct {
	stack.LinkEndpoint
	mu     sync.RWMutex
	closed bool
}

// GuardWrites pairs the endpoint's raw writes with StopInbound. Both fd://
// and tun:// hand this wrapper to the stack.
func GuardWrites(ep stack.LinkEndpoint) stack.LinkEndpoint {
	return &writeGate{LinkEndpoint: ep}
}

func (g *writeGate) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.closed {
		return 0, &tcpip.ErrClosedForSend{}
	}
	return g.LinkEndpoint.WritePackets(pkts)
}

func (g *writeGate) stopWrites() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
}
