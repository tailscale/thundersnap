package main

import (
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// echoUntilClose accepts connections and, for each, reads until EOF then
// writes the accumulated bytes back and closes. This gives the forwarder a
// clean bidirectional data-flow + half-close test: the client half-closes its
// write so the echo sees EOF, replies, and closes, letting proxyTCP finish.
func echoUntilClose(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			b, _ := io.ReadAll(c)
			c.Write(b)
		}(c)
	}
}

// freeLoopbackPort returns a loopback port bound briefly then released, so it
// is (almost certainly) free and has no listener. It asserts the port is in
// the >= 1024 range required by the fallback handler.
func freeLoopbackPort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	if port < 1024 {
		t.Fatalf("ephemeral port %d < 1024; pick an explicit high port", port)
	}
	return port
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within timeout")
}

// TestLocalhostForwardHandlerForwards verifies the full forwarding path with
// real sockets: a client connection handed to the handler's returned callback
// is spliced to a real localhost echo backend and data flows in both
// directions with correct half-close termination.
func TestLocalhostForwardHandlerForwards(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go echoUntilClose(backendLn)

	backendPort := uint16(backendLn.Addr().(*net.TCPAddr).Port)
	if backendPort < 1024 {
		t.Fatalf("backend port %d < 1024", backendPort)
	}

	handler := localhostForwardHandler()
	src := netip.MustParseAddrPort("100.64.0.1:40000")
	dst := netip.AddrPortFrom(netip.MustParseAddr("100.64.0.2"), backendPort)
	inner, intercept := handler(src, dst)
	if !intercept {
		t.Fatal("handler refused a live loopback port")
	}
	if inner == nil {
		t.Fatal("handler returned nil callback for a live loopback port")
	}

	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer frontLn.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := frontLn.Accept()
		if err != nil {
			return
		}
		inner(c)
	}()

	client, err := net.Dial("tcp", frontLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	const want = "hello, thundersnap forward"
	if _, err := client.Write([]byte(want)); err != nil {
		t.Fatalf("write: %v", err)
	}
	client.(*net.TCPConn).CloseWrite()

	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	client.Close()
	if string(got) != want {
		t.Fatalf("echo mismatch: got %q want %q", got, want)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not finish after echo completed")
	}
}

// TestLocalhostForwardHandlerRefused verifies that a loopback port with no
// listener causes the handler to signal refusal: (nil, true), which tsnet
// turns into a TCP RST -> "connection refused" on the client side.
func TestLocalhostForwardHandlerRefused(t *testing.T) {
	port := freeLoopbackPort(t)

	handler := localhostForwardHandler()
	src := netip.MustParseAddrPort("100.64.0.1:40000")
	dst := netip.AddrPortFrom(netip.MustParseAddr("100.64.0.2"), port)
	inner, intercept := handler(src, dst)
	if !intercept {
		t.Fatal("refused loopback port should return intercept=true to signal a RST")
	}
	if inner != nil {
		t.Fatal("refused loopback port should return a nil callback")
	}
}

// TestLocalhostForwardHandlerPreservesPrivilegedPorts verifies that ports
// below 1024 are left untouched (the handler reports "not handled"), matching
// the existing privileged-port behavior (SSH on 22 and friends are registered
// tsnet listeners anyway).
func TestLocalhostForwardHandlerPreservesPrivilegedPorts(t *testing.T) {
	handler := localhostForwardHandler()
	for _, port := range []uint16{22, 80, 111, 443, 1023} {
		dst := netip.AddrPortFrom(netip.MustParseAddr("100.64.0.2"), port)
		inner, intercept := handler(netip.MustParseAddrPort("100.64.0.1:40000"), dst)
		if intercept {
			t.Fatalf("port %d should not be handled; got intercept=%v inner-nil=%v", port, intercept, inner == nil)
		}
	}
}

// TestLocalhostForwardHandlerConnectionLimit verifies --forward-max-conns is
// enforced: once the active connection count reaches the limit, the next
// connection is refused (nil, true) before the loopback dial.
func TestReserveForwardConnConcurrentLimit(t *testing.T) {
	old := forwardActiveConns.Swap(0)
	defer forwardActiveConns.Store(old)

	const max = 4
	const arrivals = 64
	start := make(chan struct{})
	var wg sync.WaitGroup
	var accepted atomic.Int64
	for i := 0; i < arrivals; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if reserveForwardConn(max) {
				accepted.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := accepted.Load(); got != max {
		t.Fatalf("reservations = %d, want exactly %d", got, max)
	}
	if got := forwardActiveConns.Load(); got != max {
		t.Fatalf("active reservations = %d, want %d", got, max)
	}
	forwardActiveConns.Add(-max)
}

func TestLocalhostForwardHandlerDialFailureReleasesSlot(t *testing.T) {
	old := forwardActiveConns.Swap(0)
	defer forwardActiveConns.Store(old)
	one := 1
	oldMax := flagForwardMaxConns
	flagForwardMaxConns = &one
	defer func() { flagForwardMaxConns = oldMax }()

	port := freeLoopbackPort(t)
	inner, intercept := localhostForwardHandler()(
		netip.MustParseAddrPort("100.64.0.1:40000"),
		netip.AddrPortFrom(netip.MustParseAddr("100.64.0.2"), port),
	)
	if !intercept || inner != nil {
		t.Fatalf("closed backend result: callback-nil=%v intercept=%v, want true, true", inner == nil, intercept)
	}
	if got := forwardActiveConns.Load(); got != 0 {
		t.Fatalf("active reservations after dial failure = %d, want 0", got)
	}
}

func TestLocalhostForwardHandlerConnectionLimit(t *testing.T) {
	old := flagForwardMaxConns
	one := 1
	flagForwardMaxConns = &one
	defer func() { flagForwardMaxConns = old }()

	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	// Backend that echoes byte-for-byte and stays open until the client closes,
	// so a single connection can be held at the limit.
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 1)
				for {
					if _, err := c.Read(b); err != nil {
						return
					}
					if _, err := c.Write(b); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	backendPort := uint16(backendLn.Addr().(*net.TCPAddr).Port)

	handler := localhostForwardHandler()
	dst := netip.AddrPortFrom(netip.MustParseAddr("100.64.0.2"), backendPort)

	inner1, intercept := handler(netip.MustParseAddrPort("100.64.0.1:40000"), dst)
	if !intercept {
		t.Fatal("first connection should be accepted")
	}

	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer frontLn.Close()
	go func() {
		c, err := frontLn.Accept()
		if err != nil {
			return
		}
		inner1(c)
	}()

	client1, err := net.Dial("tcp", frontLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client1.Close()
	// Round-trip one byte to guarantee inner1 has run (and thus incremented
	// forwardActiveConns before entering proxyTCP).
	if _, err := client1.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(client1, buf); err != nil {
		t.Fatal(err)
	}

	waitFor(t, time.Second, func() bool { return forwardActiveConns.Load() == 1 })

	inner2, intercept := handler(netip.MustParseAddrPort("100.64.0.3:40000"), dst)
	if !intercept {
		t.Fatal("second connection should signal refusal (intercept=true -> RST)")
	}
	if inner2 != nil {
		t.Fatal("second connection should have a nil callback")
	}
}
