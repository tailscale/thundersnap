// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package thundersnap provides session management for container and VM environments.
package thundersnap

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/creack/pty"
)

// VMConfig holds configuration for starting a VM session.
type VMConfig struct {
	// RootFS is the path to the root filesystem to share via virtiofs.
	RootFS string
	// VMDir is the path to the directory containing cloud-hypervisor and vmlinux.
	VMDir string
	// ControlHandler is the HTTP handler for serving the control socket protocol
	// over vsock. If nil, no vsock control socket is set up.
	ControlHandler http.Handler
	// Hostname is the hostname to set inside the VM via kernel IP autoconfig.
	// If empty, defaults to "thundersnap".
	Hostname string
	// RuntimeDir is a private directory for this VM's Unix sockets.
	RuntimeDir string
	// AutocleanPath is the ts binary used to supervise VM subprocesses.
	AutocleanPath string
	// InitPrefix is an optional path prefix where the init binaries are located
	// within the virtiofs mount. For VMX mode, this might be ".vmx-<isolation>"
	// so that /bin/ts is at /.vmx-<isolation>/bin/ts in the virtiofs.
	// If empty, binaries are expected at the root of the virtiofs mount.
	InitPrefix string
}

// VsockPort is the vsock port used for the thunder control socket.
const VsockPort = 5223

// VshPort is the vsock port used for vsh shell connections.
const VshPort = 5222

// VMSession represents a running VM session.
type VMSession struct {
	virtiofsdCmd   *exec.Cmd
	passtCmd       *exec.Cmd // passt process for user-space networking
	chvCmd         *exec.Cmd
	virtiofsSock   string
	vsockSock      string       // cloud-hypervisor vsock unix socket path
	vsockListener  net.Listener // listener for control vsock connections (guest-to-host)
	done           chan struct{}
	panicked       chan struct{} // closed when guest kernel panic is detected
	controlHandler atomic.Pointer[controlHandlerHolder]
	lifecycleW     []*os.File
	closeOnce      sync.Once
	vsockMu        sync.Mutex
	vsockClosing   bool
	vsockConns     map[net.Conn]struct{}
	vsockWG        sync.WaitGroup
}

type controlHandlerHolder struct {
	handler http.Handler
}

// SetControlHandler atomically updates the HTTP handler used for vsock control
// connections. Handler values themselves must be safe for concurrent serving.
func (s *VMSession) SetControlHandler(h http.Handler) {
	if h == nil {
		s.controlHandler.Store(nil)
		return
	}
	s.controlHandler.Store(&controlHandlerHolder{handler: h})
}

// waitForSocket polls for the named unix socket to appear, up to attempts
// times with delay between checks. It returns nil as soon as the socket exists
// and an error if it never appears. The helper (a process started by us creates
// the socket asynchronously) is shared by the virtiofsd and passt startup
// paths, which previously duplicated this loop verbatim.
// autocleanCommand wraps argv with ts autoclean. passFiles become fds 3..N in
// both autoclean and the supervised child; the lifecycle pipe follows them.
// The caller must close lifecycleR immediately after starting cmd and keep
// lifecycleW open for as long as the subprocess should live.
func autocleanCommand(tsPath string, passFiles []*os.File, inheritPgrp bool, argv ...string) (cmd *exec.Cmd, lifecycleR, lifecycleW *os.File, err error) {
	lifecycleR, lifecycleW, err = os.Pipe()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create lifecycle pipe: %w", err)
	}
	lifecycleFD := 3 + len(passFiles)
	args := []string{"autoclean", fmt.Sprintf("--lifecycle-fd=%d", lifecycleFD)}
	if inheritPgrp {
		args = append(args, "--inherit-pgrp")
	}
	for i := range passFiles {
		args = append(args, fmt.Sprintf("--pass-fd=%d", 3+i))
	}
	args = append(args, "--")
	args = append(args, argv...)
	cmd = exec.Command(tsPath, args...)
	cmd.ExtraFiles = append(append([]*os.File(nil), passFiles...), lifecycleR)
	return cmd, lifecycleR, lifecycleW, nil
}

func waitForSocket(path string, attempts int, delay time.Duration) error {
	for i := 0; i < attempts; i++ {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(delay)
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	return nil
}

// StartVM starts a new VM session with the given configuration.
func StartVM(cfg VMConfig) (*VMSession, error) {
	if cfg.RuntimeDir == "" {
		return nil, fmt.Errorf("RuntimeDir is required")
	}
	if cfg.AutocleanPath == "" {
		return nil, fmt.Errorf("AutocleanPath is required")
	}
	if err := os.MkdirAll(cfg.RuntimeDir, 0755); err != nil {
		return nil, fmt.Errorf("create VM runtime dir: %w", err)
	}
	virtiofsSock := filepath.Join(cfg.RuntimeDir, "virtiofs.sock")
	vsockSock := filepath.Join(cfg.RuntimeDir, "vsock.sock")
	passtSock := filepath.Join(cfg.RuntimeDir, "passt.sock")

	// Start virtiofsd
	log.Printf("Starting virtiofsd with shared-dir=%s", cfg.RootFS)
	// virtiofsd, when run as root, always calls drop_capabilities() which capset()s
	// a fixed set of 8 caps including CAP_SETFCAP. Many container runtimes drop
	// CAP_SETFCAP from the bounding set (e.g. the default Docker/containerd
	// bounding set 0x1ff5dbeefff omits it), causing that capset() to fail with
	// EPERM and virtiofsd to exit(1) immediately — leaving a stale vhost-user
	// socket, so cloud-hypervisor gets ECONNREFUSED and the VM never boots.
	// --modcaps=-setfcap tells virtiofsd not to require CAP_SETFCAP; virtiofsd
	// only uses it to set file capabilities on files, which our rootfs does not
	// need, so dropping it is safe on both hosts and containers.
	//
	// TODO: once thundersnap has configurable isolation levels, a nested
	// thundersnapd could run in a lower-isolation mode that retains CAP_SETFCAP
	// in its bounding set, making this flag unnecessary in that mode. That mode
	// doesn't exist today, so we always pass the flag.
	virtiofsdCmd, virtiofsdLifecycleR, virtiofsdLifecycle, err := autocleanCommand(cfg.AutocleanPath, nil, false,
		"/usr/libexec/virtiofsd",
		"--socket-path="+virtiofsSock,
		"--shared-dir="+cfg.RootFS,
		"--cache=always",
		"--modcaps=-setfcap",
	)
	if err != nil {
		return nil, err
	}
	virtiofsdCmd.Stderr = os.Stderr
	if err := virtiofsdCmd.Start(); err != nil {
		virtiofsdLifecycleR.Close()
		virtiofsdLifecycle.Close()
		return nil, fmt.Errorf("start virtiofsd: %w", err)
	}
	virtiofsdLifecycleR.Close()

	// cleanup tears down everything started so far, in reverse order. Each
	// startup failure path below appends its just-started resource and calls
	// cleanup(), replacing the five copy-pasted teardown ladders that this
	// function previously grew incrementally (a prime source of leaks).
	var passtCmd *exec.Cmd
	cleanup := func() {
		if passtCmd != nil {
			passtCmd.Process.Kill()
			passtCmd.Wait()
		}
		virtiofsdCmd.Process.Kill()
		virtiofsdCmd.Wait()
		virtiofsdLifecycle.Close()
	}

	// Wait for virtiofsd socket to be created
	if err := waitForSocket(virtiofsSock, 50, 100*time.Millisecond); err != nil {
		cleanup()
		return nil, fmt.Errorf("virtiofsd socket not created: %w", err)
	}
	log.Printf("virtiofsd socket ready at %s", virtiofsSock)

	// Start passt for user-space networking (provides outgoing network without iptables)
	// Use --vhost-user mode for cloud-hypervisor's virtio-net socket interface
	// Configure NAT-style addressing (like QEMU user networking) so DHCP clients
	// get predictable private addresses instead of the host's addresses.
	log.Printf("Starting passt for user-space networking")
	passtCmd, passtLifecycleR, passtLifecycle, err := autocleanCommand(cfg.AutocleanPath, nil, false, "passt",
		"--socket", passtSock,
		"--vhost-user", // vhost-user mode for cloud-hypervisor
		"--foreground", // stay in foreground for process management
		"--quiet",      // reduce log noise
		"--runas", "0", // retain access to the root-owned runtime directory
		"-a", "10.0.2.15", // guest address (QEMU-style NAT)
		"-g", "10.0.2.2", // gateway address
		"-D", "none", // don't intercept DNS
	)
	if err != nil {
		cleanup()
		return nil, err
	}
	// Note: passt creates a user namespace (CLONE_NEWUSER) for sandboxing
	// regardless of --runas. This fails in containers that don't allow
	// CLONE_NEWUSER (e.g., some thundersnap container configurations). When
	// that happens, passt logs "Couldn't create user namespace" but may still
	// create its socket — however, the vhost-user connection from
	// cloud-hypervisor will fail because passt isn't functioning correctly.
	// This is an environment limitation, not a thundersnap code bug. The fix
	// is to allow CLONE_NEWUSER in the container (kernel/container config).
	passtCmd.Stderr = os.Stderr
	if err := passtCmd.Start(); err != nil {
		passtLifecycleR.Close()
		passtLifecycle.Close()
		passtCmd = nil // not started; don't let cleanup deref a nil Process
		cleanup()
		return nil, fmt.Errorf("start passt: %w", err)
	}
	passtLifecycleR.Close()

	// Wait for passt socket to be created
	if err := waitForSocket(passtSock, 50, 100*time.Millisecond); err != nil {
		cleanup()
		return nil, fmt.Errorf("passt socket not created: %w", err)
	}
	log.Printf("passt socket ready at %s", passtSock)

	// Paths to cloud-hypervisor and kernel
	chvPath := filepath.Join(cfg.VMDir, "cloud-hypervisor")
	kernelPath := filepath.Join(cfg.VMDir, "vmlinux")

	// Build kernel command line
	// The VM uses /bin/sh as init, which runs a script that:
	// 1. Calls "ts drop-caps-and-run" to set up /dev (consistent with container mode)
	// 2. Starts vshd in the foreground
	// 3. Powers off the VM when vshd exits
	//
	// Networking is configured via the kernel's IP autoconfiguration (ip=) rather
	// than running ip commands in userspace. Format: ip=<client-ip>::<gw-ip>:<netmask>:<hostname>:<device>:<autoconf>
	// This requires CONFIG_IP_PNP=y in the kernel config.
	//
	// We run ts directly as the kernel's init (PID 1) so it can perform the
	// destructive mount setup that drop-caps-and-run requires (the pid-1 safety
	// gate rejects non-PID-1 callers). The kernel passes everything after "--"
	// as init args, which ts dispatches to the drop-caps-and-run subcommand.
	//
	// panic=1 tells the kernel to reboot 1 second after a panic. Since there's
	// no bootable device, cloud-hypervisor will exit when the VM reboots.
	hostname := cfg.Hostname
	if hostname == "" {
		hostname = "thundersnap"
	}
	// Build paths to binaries, accounting for optional InitPrefix
	tsBin := "/bin/ts"
	shBin := "/bin/sh" // shell used after drop-caps-and-run
	vshdBin := "/sbin/vshd"
	if cfg.InitPrefix != "" {
		// VMX mode: all binaries are in /<InitPrefix>/, vshd runs without chroot
		// (it needs access to /dev/vsock which is at the virtiofs root)
		tsBin = "/" + cfg.InitPrefix + "/bin/ts"
		shBin = "/" + cfg.InitPrefix + "/bin/sh"
		vshdBin = "/" + cfg.InitPrefix + "/sbin/vshd"
	}
	// Note: In VMX mode, we don't chroot the init process. vshd runs at the virtiofs
	// root so it can access /dev/vsock and spawn containers with chroot into frame paths.
	//
	// --vsock tells drop-caps-and-run to expose /dev/vsock in the controlled /dev
	// it builds: the vshd that runs as this VM's init listens on AF_VSOCK. (The
	// kernel does not auto-mount devtmpfs in the guest, so /dev/vsock would
	// otherwise be absent.) Containers never get this flag.
	// Run ts directly as the kernel's init (PID 1). Previously this used
	// `init=<sh> -c "exec <ts> drop-caps-and-run ..."` but /bin/sh is a symlink
	// to ts (mvdan/sh shell mode), whose `exec` builtin forks instead of
	// replacing the process — so ts drop-caps-and-run was never PID 1, which
	// trips the pid-1 safety gate in cmdDropCapsAndRun. By setting init=<ts>
	// directly, the kernel starts ts as PID 1, and ts dispatches to the
	// drop-caps-and-run subcommand with the remaining init args.
	cmdline := fmt.Sprintf(`console=ttyS0 panic=1 rootfstype=virtiofs root=rootfs rw ip=10.0.2.15::10.0.2.2:255.255.255.0:%s:eth0:off init=%s -- drop-caps-and-run --vsock %s -c "echo nameserver 8.8.8.8 > /etc/resolv.conf; exec %s"`, hostname, tsBin, shBin, vshdBin)

	// Create pipe for event monitor - cloud-hypervisor writes events, we read them
	eventReadPipe, eventWritePipe, err := os.Pipe()
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("create event monitor pipe: %w", err)
	}

	// Start cloud-hypervisor
	// --pvpanic enables the pvpanic device which allows the guest to signal panic to the host
	// --event-monitor fd=N tells cloud-hypervisor to write JSON events to the pipe
	// ExtraFiles[0] becomes fd 3 in the child process (after stdin=0, stdout=1, stderr=2)
	log.Printf("Starting cloud-hypervisor")
	const eventMonitorFd = 3
	chvArgs := []string{
		"--kernel", kernelPath,
		"--cpus", "boot=1",
		"--memory", "size=512M,shared=on",
		"--fs", fmt.Sprintf("tag=rootfs,socket=%s", virtiofsSock),
		"--net", fmt.Sprintf("vhost_user=true,socket=%s,num_queues=2", passtSock),
		"--cmdline", cmdline,
		"--serial", "tty",
		"--console", "off",
		"--pvpanic",
		"--event-monitor", fmt.Sprintf("fd=%d", eventMonitorFd),
	}
	// Add vsock if we have a control handler. cid=3 is the guest's context ID
	// (the host is always CID 2); the guest dials the host at CID 2 and
	// cloud-hypervisor maps that to the per-port unix socket we listen on below.
	if cfg.ControlHandler != nil {
		chvArgs = append(chvArgs, "--vsock", fmt.Sprintf("cid=3,socket=%s", vsockSock))
	}
	chvArgv := append([]string{chvPath}, chvArgs...)
	chvCmd, chvLifecycleR, chvLifecycle, err := autocleanCommand(cfg.AutocleanPath, []*os.File{eventWritePipe}, true, chvArgv...)
	if err != nil {
		eventReadPipe.Close()
		eventWritePipe.Close()
		cleanup()
		return nil, err
	}

	session := &VMSession{
		virtiofsdCmd: virtiofsdCmd,
		passtCmd:     passtCmd,
		chvCmd:       chvCmd,
		virtiofsSock: virtiofsSock,
		vsockSock:    vsockSock,
		done:         make(chan struct{}),
		panicked:     make(chan struct{}),
		lifecycleW:   []*os.File{virtiofsdLifecycle, passtLifecycle, chvLifecycle},
	}
	session.SetControlHandler(cfg.ControlHandler)

	// Run cloud-hypervisor in headless mode with a PTY (required for --serial tty)
	// Console output goes to our log system via a goroutine
	ptmx, err := pty.Start(chvCmd)
	if err != nil {
		chvLifecycleR.Close()
		chvLifecycle.Close()
		eventReadPipe.Close()
		eventWritePipe.Close()
		cleanup()
		return nil, fmt.Errorf("start cloud-hypervisor with pty: %w", err)
	}
	chvLifecycleR.Close()
	log.Printf("cloud-hypervisor started with PID %d", chvCmd.Process.Pid)

	// Close write end of event pipe in parent - cloud-hypervisor has its own copy
	eventWritePipe.Close()

	// Any member exiting tears down the whole VM cohort. There is exactly one
	// waiter per command, and Done closes only after all three are reaped.
	exited := make(chan string, 3)
	for name, cmd := range map[string]*exec.Cmd{"virtiofsd": virtiofsdCmd, "passt": passtCmd, "cloud-hypervisor": chvCmd} {
		go func(name string, cmd *exec.Cmd) {
			_ = cmd.Wait()
			exited <- name
		}(name, cmd)
	}
	go func() {
		first := <-exited
		log.Printf("VM cohort member %s exited; killing cohort", first)
		session.kill()
		for i := 1; i < 3; i++ {
			<-exited
		}
		ptmx.Close()
		eventReadPipe.Close()
		close(session.done)
	}()

	// Log console output from VM (prefix each line with "vm:")
	go func() {
		scanner := bufio.NewScanner(ptmx)
		for scanner.Scan() {
			log.Printf("vm: %s", scanner.Text())
		}
	}()

	// Monitor event stream for panic events
	go session.monitorEvents(eventReadPipe)

	// Start vsock listener if we have a control handler
	// Cloud-hypervisor's vsock uses a naming convention: when guest connects to
	// CID 2 (host) on port N, it looks for a Unix socket at <vsock-socket>_N
	if cfg.ControlHandler != nil {
		vsockPortSock := fmt.Sprintf("%s_%d", vsockSock, VsockPort)
		log.Printf("Creating vsock listener at %s for port %d", vsockPortSock, VsockPort)

		// Listen on the port-specific Unix socket
		ln, err := net.Listen("unix", vsockPortSock)
		if err != nil {
			session.Close()
			return nil, fmt.Errorf("listen on vsock socket: %w", err)
		}
		session.vsockListener = ln

		// Handle vsock connections in background
		go session.serveVsock()
	}

	return session, nil
}

// Wait blocks until the VM exits. It always returns a nil error; the return
// type is kept for API symmetry with other session types. Callers that only
// need to wait may prefer ranging over Done().
func (s *VMSession) Wait() error {
	<-s.done
	return nil
}

// Done returns a channel that is closed when the VM exits.
func (s *VMSession) Done() <-chan struct{} {
	return s.done
}

// Panicked returns a channel that is closed when a guest kernel panic is detected.
func (s *VMSession) Panicked() <-chan struct{} {
	return s.panicked
}

// chvEvent represents a cloud-hypervisor event from the event monitor stream.
type chvEvent struct {
	Source string `json:"source"`
	Event  string `json:"event"`
}

// monitorEvents reads the cloud-hypervisor event stream and detects panics.
// Cloud-hypervisor outputs pretty-printed JSON objects, so we use a JSON decoder
// which handles multi-line JSON correctly. It returns when the stream reaches
// EOF (VM exited) or a panic event is seen.
//
// NOTE (robustness): a single decode error currently stops panic monitoring for
// the rest of the VM's life. That is acceptable because the stream is produced
// by cloud-hypervisor itself (well-formed in practice) and a missed panic only
// loses the fast-path notification, not correctness; the VM still exits via done.
func (s *VMSession) monitorEvents(r io.Reader) {
	decoder := json.NewDecoder(r)
	for {
		var event chvEvent
		if err := decoder.Decode(&event); err != nil {
			if err == io.EOF {
				return
			}
			log.Printf("event-monitor: decode error: %v", err)
			return
		}
		log.Printf("event-monitor: source=%s event=%s", event.Source, event.Event)
		if event.Source == "guest" && event.Event == "panic" {
			log.Printf("event-monitor: guest kernel panic detected!")
			close(s.panicked)
			return
		}
	}
}

// Close terminates the VM session and cleans up resources.
func (s *VMSession) Close() error {
	s.kill()
	<-s.done
	return nil
}

func (s *VMSession) kill() {
	s.closeOnce.Do(func() {
		s.vsockMu.Lock()
		s.vsockClosing = true
		if s.vsockListener != nil {
			_ = s.vsockListener.Close()
		}
		for conn := range s.vsockConns {
			_ = conn.Close()
		}
		s.vsockMu.Unlock()
		for _, f := range s.lifecycleW {
			_ = f.Close()
		}
	})
	// vsockClosing prevents the accept loop from adding more work after this
	// wait begins. Drain handlers so Close never returns while they use VM state.
	s.vsockWG.Wait()
}

// serveVsock accepts connections on the vsock listener and serves the control protocol.
func (s *VMSession) serveVsock() {
	for {
		conn, err := s.vsockListener.Accept()
		if err != nil {
			// Listener was closed
			return
		}
		s.vsockMu.Lock()
		if s.vsockClosing {
			s.vsockMu.Unlock()
			conn.Close()
			return
		}
		if s.vsockConns == nil {
			s.vsockConns = make(map[net.Conn]struct{})
		}
		s.vsockConns[conn] = struct{}{}
		s.vsockWG.Add(1)
		s.vsockMu.Unlock()
		go func() {
			defer s.vsockWG.Done()
			defer func() {
				s.vsockMu.Lock()
				delete(s.vsockConns, conn)
				s.vsockMu.Unlock()
			}()
			s.handleVsockConnection(conn)
		}()
	}
}

// handleVsockConnection handles a single vsock connection from the guest.
// The guest opens a raw TCP-like connection, and we serve exactly one HTTP
// request over it (HTTP/1.0 style), then close — there is intentionally no
// keep-alive loop.
func (s *VMSession) handleVsockConnection(conn net.Conn) {
	defer conn.Close()

	// Parse the single HTTP request (request line + headers).
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	reader := bufio.NewReader(conn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		if err != io.EOF {
			log.Printf("vsock: failed to read request: %v", err)
		}
		return
	}

	// Control requests are small JSON messages. Reject bodies beyond the cap
	// before a handler can allocate from an attacker-controlled Content-Length.
	req.Body = http.MaxBytesReader(nil, req.Body, 1<<20)
	_ = conn.SetReadDeadline(time.Time{})

	// Create a response writer with a strict body-memory ceiling.
	rw := &vsockResponseWriter{
		conn:    conn,
		headers: make(http.Header),
	}

	log.Printf("vsock: handling request %s %s", req.Method, req.URL.Path)

	h := s.controlHandler.Load()
	if h == nil || h.handler == nil {
		http.Error(rw, "control handler unavailable", http.StatusServiceUnavailable)
	} else {
		h.handler.ServeHTTP(rw, req)
	}

	if err := rw.finish(); err != nil {
		log.Printf("vsock: failed to write response: %v", err)
	}
}

// vsockResponseWriter implements http.ResponseWriter for vsock connections.
const maxVsockResponseBytes = 8 << 20

var errVsockResponseTooLarge = errors.New("vsock response exceeds 8 MiB limit")

type vsockResponseWriter struct {
	conn       net.Conn
	headers    http.Header
	statusCode int
	body       []byte
}

func (w *vsockResponseWriter) Header() http.Header {
	return w.headers
}

func (w *vsockResponseWriter) Write(data []byte) (int, error) {
	if len(data) > maxVsockResponseBytes-len(w.body) {
		return 0, errVsockResponseTooLarge
	}
	w.body = append(w.body, data...)
	return len(data), nil
}

func (w *vsockResponseWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
}

func (w *vsockResponseWriter) finish() error {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}

	// Write status line
	statusText := http.StatusText(w.statusCode)
	if _, err := fmt.Fprintf(w.conn, "HTTP/1.0 %d %s\r\n", w.statusCode, statusText); err != nil {
		return err
	}

	// Write content-length header
	w.headers.Set("Content-Length", strconv.Itoa(len(w.body)))

	// Write headers
	for key, values := range w.headers {
		for _, value := range values {
			if _, err := fmt.Fprintf(w.conn, "%s: %s\r\n", key, value); err != nil {
				return err
			}
		}
	}

	// End headers
	if _, err := w.conn.Write([]byte("\r\n")); err != nil {
		return err
	}

	// Write body (skip a zero-length write, which is a no-op on the wire).
	if len(w.body) > 0 {
		if _, err := w.conn.Write(w.body); err != nil {
			return err
		}
	}

	return nil
}

// VshSocketPath returns the Unix socket path for connecting to the VM's vsh daemon.
// Callers can dial this socket and use the cloud-hypervisor vsock protocol
// (send "CONNECT <port>\n", wait for "OK <port>\n") to connect to vshd in the guest.
func (s *VMSession) VshSocketPath() string {
	return s.vsockSock
}
