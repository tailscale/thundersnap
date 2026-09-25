// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// thundersnapd is a Tailscale tsnet-based SSH server that provides
// isolated container environments for each user session.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pborman/getopt/v2"
	ssh "github.com/tailscale/gliderssh"
	"github.com/tailscale/thundersnap/btrfsutil"
	"github.com/tailscale/thundersnap/cgroup"
	"github.com/tailscale/thundersnap/frameid"
	"github.com/tailscale/thundersnap/frames"
	"github.com/tailscale/thundersnap/refs"
	"github.com/tailscale/thundersnap/snapsubdir"
	"github.com/tailscale/thundersnap/thunderproto"
	"github.com/tailscale/thundersnap/thundersnap"
	"github.com/tailscale/thundersnap/tsm"
	"github.com/tailscale/thundersnap/version"
	gossh "golang.org/x/crypto/ssh"
	"tailscale.com/client/tailscale"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

func init() {
	// Configure tsnet to cache and reuse the netmap, which allows the server
	// to start serving requests faster when reconnecting after being offline.
	// These must be set before any tsnet.Server.Up() calls.
	os.Setenv("TS_FORCE_CACHE_NETMAP", "1")
	os.Setenv("TS_USE_CACHED_NETMAP", "1")
}

var (
	flagDataDir *string
	// flagFsDir and flagSnapsDir are derived from --data-dir
	// (<data-dir>/fs and <data-dir>/snaps) rather than being flags themselves.
	flagFsDir      *string
	flagSnapsDir   *string
	flagVmDir      *string
	flagLibexecDir *string
	flagPolicyPath *string
	flagMesh       *bool
	flagNfsd       *bool
	flagNfsPort    *int
	// flagForwardMaxConns bounds the number of simultaneous localhost-forwarded
	// tailnet TCP connections (ports >= 1024); 0 disables the limit.
	flagForwardMaxConns *int

	// globalPolicy holds the loaded policy file for grant matching
	globalPolicy *PolicyFile

	// authURLFile is the path where the server writes the auth URL
	// while waiting for Tailscale login. The --activate client reads it.
	// Derived from --state-dir in main() so multiple instances don't conflict.
	authURLFile string

	// statusFile is the path where the server writes its current status.
	// Derived from --state-dir in main() so multiple instances don't conflict.
	statusFile string

	// controlSocket is the path for the local admin control socket.
	// Used for commands like --force-reauth that need to communicate with
	// the running daemon.
	controlSocket = "/run/thundersnap/control.sock"

	// globalTsnetHostname stores the tsnet hostname (FQDN) for use by VM sessions.
	// Set after tsnet.Server.Up() completes. Protected by globalTsnetHostnameMu.
	globalTsnetHostname   string
	globalTsnetHostnameMu sync.RWMutex

	// runtimeDir is unique to this daemon incarnation. Runtime artifacts are
	// deliberately left behind on shutdown and reclaimed by a future startup.
	runtimeDir string
	vmSerial   atomic.Uint64

	// fsDirLibexec is the path to $fs-dir/libexec/ where binaries are cached
	// for btrfs reflink copying into frames. This is on the same filesystem
	// as frames, allowing reflinks to work even when the original libexec-dir
	// is on a different filesystem.
	fsDirLibexec string

	// testModeUser is set via --test-user and overrides the identity lookup
	// for all SSH connections. When non-empty, the daemon is in test mode.
	testModeUser string
)

// controlServerManager manages shared control servers for container sessions.
// Multiple SSH sessions to the same rootFS share one control server.
type controlServerManager struct {
	mu      sync.Mutex
	servers map[string]*managedControlServer // key: rootFS path
}

type managedControlServer struct {
	server   *controlServer
	refCount int
	stopping bool
	deleting bool
	stopped  chan struct{}
}

var controlServers = &controlServerManager{
	servers: make(map[string]*managedControlServer),
}

// getOrCreateControlServer returns an existing control server or creates a new one.
// The caller must call releaseControlServer when done.
func (m *controlServerManager) getOrCreateControlServer(rootFS string) (*controlServer, error) {
	for {
		m.mu.Lock()
		if ms, ok := m.servers[rootFS]; ok {
			if ms.stopping || ms.deleting {
				stopped := ms.stopped
				m.mu.Unlock()
				<-stopped
				continue
			}
			ms.refCount++
			refCount := ms.refCount
			server := ms.server
			m.mu.Unlock()
			log.Printf("Reusing control server for %s (refCount=%d)", rootFS, refCount)
			return server, nil
		}

		// Reserve the key before dropping the lock so deletion and another
		// creator cannot pass each other while the socket is being bound.
		ms := &managedControlServer{stopping: true, stopped: make(chan struct{})}
		m.servers[rootFS] = ms
		m.mu.Unlock()

		if info, err := os.Stat(rootFS); err != nil {
			m.clearPendingControlServer(rootFS, ms)
			return nil, fmt.Errorf("stat frame root %s: %w", rootFS, err)
		} else if !info.IsDir() {
			m.clearPendingControlServer(rootFS, ms)
			return nil, fmt.Errorf("frame root %s is not a directory", rootFS)
		}
		sockPath := filepath.Join(rootFS, "id", "thunder.sock")
		cs, err := startControlServer(sockPath, rootFS)
		if err != nil {
			m.clearPendingControlServer(rootFS, ms)
			return nil, err
		}

		m.mu.Lock()
		ms.server = cs
		ms.refCount = 1
		ms.stopping = false
		close(ms.stopped)
		m.mu.Unlock()
		log.Printf("Created new control server for %s", rootFS)
		return cs, nil
	}
}

func (m *controlServerManager) clearPendingControlServer(rootFS string, ms *managedControlServer) {
	m.mu.Lock()
	if m.servers[rootFS] == ms {
		delete(m.servers, rootFS)
	}
	close(ms.stopped)
	m.mu.Unlock()
}

// releaseControlServer decrements the reference count and closes the server if zero.
//
// Do not wait for the listener's Accept loop while holding m.mu. Closing a
// listener normally wakes Accept immediately, but that has not been reliable
// for every Unix-socket implementation (in particular under some VM/filesystem
// combinations). Holding this mutex across Close turns a stuck control-server
// teardown into a daemon-wide session deadlock: unrelated frames cannot even
// acquire their control-server entry.
func (m *controlServerManager) releaseControlServer(rootFS string) {
	m.mu.Lock()

	ms, ok := m.servers[rootFS]
	if !ok {
		m.mu.Unlock()
		return
	}

	ms.refCount--
	log.Printf("Released control server for %s (refCount=%d)", rootFS, ms.refCount)
	if ms.refCount > 0 {
		m.mu.Unlock()
		return
	}

	// Mark the entry stopping, then tear it down without holding m.mu. Keep the
	// entry visible so a concurrent caller for this same rootFS waits instead of
	// racing a new bind against the old listener.
	ms.stopping = true
	ms.stopped = make(chan struct{})
	m.mu.Unlock()

	if err := ms.server.Close(); err != nil {
		log.Printf("warning: failed to close control server for %s: %v", rootFS, err)
	}

	m.mu.Lock()
	if m.servers[rootFS] == ms {
		delete(m.servers, rootFS)
	}
	close(ms.stopped)
	m.mu.Unlock()
	log.Printf("Closed control server for %s", rootFS)
}

// getActiveFrameCount returns the number of active sessions for a frame.
// This is the refCount of the frame's control server (how many SSH sessions
// are currently connected to it).
func getActiveFrameCount(framePath string) int {
	return controlServers.getSessionCount(framePath)
}

// getSessionCount returns the number of active sessions for a frame (the
// refCount of its control server, or 0 if no control server exists).
func (m *controlServerManager) getSessionCount(rootFS string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ms, ok := m.servers[rootFS]; ok {
		return ms.refCount
	}
	return 0
}

// beginDeleteFrame atomically prevents new control/enter sessions from taking
// a reference while deletion checks current ownership. Callers must invoke
// endDeleteFrame if deletion is aborted; a successful deletion closes the
// entry through releaseDeleteFrame.
func (m *controlServerManager) beginDeleteFrame(rootFS string) (bool, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ms, ok := m.servers[rootFS]
	if !ok {
		ms = &managedControlServer{}
		m.servers[rootFS] = ms
	}
	if ms.stopping || ms.deleting || ms.refCount != 0 {
		if ms.server == nil && ms.refCount == 0 && !ms.stopping && !ms.deleting {
			delete(m.servers, rootFS)
		}
		return false, ms.refCount
	}
	ms.deleting = true
	ms.stopped = make(chan struct{})
	return true, ms.refCount
}

func (m *controlServerManager) endDeleteFrame(rootFS string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ms, ok := m.servers[rootFS]; ok && ms.deleting {
		ms.deleting = false
		if ms.server == nil {
			delete(m.servers, rootFS)
		}
		close(ms.stopped)
	}
}

func (m *controlServerManager) releaseDeleteFrame(rootFS string) {
	m.mu.Lock()
	ms, ok := m.servers[rootFS]
	if !ok || !ms.deleting {
		m.mu.Unlock()
		return
	}
	ms.stopping = true
	stopped := ms.stopped
	m.mu.Unlock()

	if ms.server != nil {
		if err := ms.server.Close(); err != nil {
			log.Printf("warning: failed to close control server for deleted frame %s: %v", rootFS, err)
		}
	}

	m.mu.Lock()
	if m.servers[rootFS] == ms {
		delete(m.servers, rootFS)
	}
	close(stopped)
	m.mu.Unlock()
}

// countAllSessions returns the total number of active container sessions
// across all frames.
func (m *controlServerManager) countAllSessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	total := 0
	for _, ms := range m.servers {
		total += ms.refCount
	}
	return total
}

// getTsnetHostname returns the current tsnet hostname (FQDN).
func getTsnetHostname() string {
	globalTsnetHostnameMu.RLock()
	defer globalTsnetHostnameMu.RUnlock()
	return globalTsnetHostname
}

// vmxSessionManager tracks running VMX isolation VMs.
// Each VM hosts multiple frames as containers.
// Keyed by "tailscaleUser/isolationName" (not vmUser like vmSessionManager).
type vmxSessionManager struct {
	mu       sync.Mutex
	sessions map[string]*managedVMXSession
}

// managedVMXSession represents an outer VM that hosts containers.
type managedVMXSession struct {
	key           string
	session       *thundersnap.VMSession
	vsockPath     string
	refCount      int
	done          chan struct{}
	stopping      bool
	stopped       chan struct{}
	panicked      <-chan struct{}
	vmRootFS      string // the outer VM's minimal rootfs (fs-dir/<user>/.vmx-<isolation>/)
	tailscaleUser string
	isolationName string
}

var vmxSessions = &vmxSessionManager{
	sessions: make(map[string]*managedVMXSession),
}

// getOrCreateVMX returns an existing VMX session or creates a new one.
// The caller must call releaseVMX when done.
// userFsDir is the path to fs-dir/<user>/ which becomes the virtiofs root.
// initPrefix is the subdirectory within userFsDir containing the VMX rootfs (e.g., ".vmx-<isolation>").
func (m *vmxSessionManager) getOrCreateVMX(tailscaleUser, isolationName, userFsDir, initPrefix, vmDir string, controlHandler http.Handler) (*managedVMXSession, error) {
	key := tailscaleUser + "/" + isolationName

	for {
		m.mu.Lock()

		// A last-release owns shutdown until Close completes. Wait without
		// holding the manager lock, then retry; this prevents overlapping VMs
		// (and socket binds) for the same key while allowing other keys through.
		if ms, ok := m.sessions[key]; ok {
			if ms.stopping {
				stopped := ms.stopped
				m.mu.Unlock()
				<-stopped
				continue
			}
			select {
			case <-ms.done:
				// The monitor can race this lookup. Remove only this instance;
				// never evict a replacement installed for the same key.
				if m.sessions[key] == ms {
					delete(m.sessions, key)
				}
			default:
				ms.refCount++
				refCount := ms.refCount
				ms.session.SetControlHandler(controlHandler)
				m.mu.Unlock()
				log.Printf("VMX session %s: reusing existing session (refCount=%d)", key, refCount)
				return ms, nil
			}
		}

		break
	}
	defer m.mu.Unlock()

	// Create new VMX session
	// The virtiofs root is fs-dir/<user>/, so:
	// - VMX rootfs binaries are at /<initPrefix>/bin/ts, /<initPrefix>/sbin/vshd
	// - Frame rootfs directories are at /<frame>/
	log.Printf("VMX session %s: starting new VM (userFsDir=%s, initPrefix=%s)", key, userFsDir, initPrefix)

	// Prepare the outer VM's minimal rootfs exactly once, here at VM-open
	// time, rather than per SSH session. This runs under m.mu before StartVM,
	// so concurrent first sessions for the same VM no longer race in
	// prepareVMXRootFS (both previously saw the directory missing and then
	// cp --reflink=always could not overwrite the other's copy). When the VM
	// is reused by later sessions this block is not reached at all.
	vmxRootFS := filepath.Join(userFsDir, initPrefix)
	if err := prepareVMXRootFS(vmxRootFS); err != nil {
		return nil, fmt.Errorf("prepare VMX rootfs: %w", err)
	}

	vmRuntimeDir := filepath.Join(runtimeDir, fmt.Sprintf("vm-%d", vmSerial.Add(1)))
	session, err := thundersnap.StartVM(thundersnap.VMConfig{
		RootFS:         userFsDir,
		VMDir:          vmDir,
		RuntimeDir:     vmRuntimeDir,
		AutocleanPath:  filepath.Join(fsDirLibexec, "ts"),
		ControlHandler: controlHandler,
		Hostname:       getTsnetHostname(),
		InitPrefix:     initPrefix,
	})
	if err != nil {
		return nil, err
	}

	ms := &managedVMXSession{
		key:           key,
		session:       session,
		vsockPath:     session.VshSocketPath(),
		refCount:      1,
		done:          make(chan struct{}),
		panicked:      session.Panicked(),
		vmRootFS:      vmxRootFS,
		tailscaleUser: tailscaleUser,
		isolationName: isolationName,
	}

	// Monitor VM exit in background
	go func() {
		<-session.Done()
		close(ms.done)
		m.mu.Lock()
		removed := false
		if m.sessions[key] == ms && !ms.stopping {
			delete(m.sessions, key)
			removed = true
		}
		m.mu.Unlock()
		if removed {
			log.Printf("VMX session %s: VM exited, removed from manager", key)
		}
	}()

	m.sessions[key] = ms
	return ms, nil
}

// releaseVMX releases the exact instance acquired by getOrCreateVMX. Looking
// it up again by key is unsafe: the VM may have exited and been replaced while
// this caller was using the old instance.
func (m *vmxSessionManager) releaseVMX(ms *managedVMXSession) {
	if ms == nil {
		return
	}

	m.mu.Lock()
	if ms.refCount <= 0 {
		m.mu.Unlock()
		return
	}
	ms.refCount--
	log.Printf("VMX session %s: released (refCount=%d)", ms.key, ms.refCount)
	if ms.refCount != 0 || ms.stopping || m.sessions[ms.key] != ms {
		m.mu.Unlock()
		return
	}

	ms.stopping = true
	ms.stopped = make(chan struct{})
	m.mu.Unlock()

	log.Printf("VMX session %s: no more clients, shutting down VM", ms.key)
	ms.session.Close()

	m.mu.Lock()
	if m.sessions[ms.key] == ms {
		delete(m.sessions, ms.key)
	}
	close(ms.stopped)
	m.mu.Unlock()
}

// maxUnixSocketPath is the maximum length for a Unix socket path. Linux uses
// a 108-byte sun_path buffer including the null terminator, so 107 usable bytes.
const maxUnixSocketPath = 107

// shortSocketDir returns a short path to the given directory, creating a symlink
// in /tmp if the directory path is too long for Unix socket operations. Returns
// the short path (which may be the original if it's already short enough) and a
// cleanup function to remove the symlink when done.
func shortSocketDir(dir string) (shortDir string, cleanup func(), err error) {
	// Create a unique symlink name using a hash of the original path.
	h := fnv.New32a()
	h.Write([]byte(dir))
	linkPath := fmt.Sprintf("/tmp/.ts-sock-%x", h.Sum32())

	os.Remove(linkPath) // Remove stale symlink
	if err := os.Symlink(dir, linkPath); err != nil {
		return "", nil, err
	}

	cleanup = func() { os.Remove(linkPath) }
	return linkPath, cleanup, nil
}

// hostVshdManager runs a single host-mode vshd process listening on a Unix
// socket. Host container sessions dial this socket and speak the same vshd wire
// protocol as VM sessions, so runContainerSession and runVMXSession share one
// transport (proxyVshdSession). The vshd process itself anchors the shared
// PID/mount/UTS namespaces per container rootfs via containerns.Manager, exactly
// as the in-VM vshd does, keeping host and VM enter-container-ns code identical.
//
// One vshd serves every frame: per-session the daemon sends the frame rootfs in
// the VMX request header, and vshd's buildSessionCmd joins/creates that frame's
// namespace. The process is started lazily on first session and reused.
type hostVshdManager struct {
	mu             sync.Mutex
	cmd            *exec.Cmd
	sockPath       string
	lifecycleFd    *os.File // write end of lifecycle pipe; kept open to keep vshd alive
	symlinkCleanup func()   // cleanup function for socket path symlink, if any
}

var hostVshd = &hostVshdManager{}

// ensure starts the host vshd process (idempotently) and returns the Unix
// socket path that sessions should dial.
func (m *hostVshdManager) ensure() (sockPath string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cmd != nil && m.cmd.Process != nil {
		// Verify it is still alive (signal 0 is an existence probe).
		if perr := m.cmd.Process.Signal(syscall.Signal(0)); perr == nil {
			return m.sockPath, nil
		}
		// Died - reap and restart below.
		log.Printf("host vshd died, restarting")
		m.cmd.Wait()
		m.cmd = nil
		if m.lifecycleFd != nil {
			m.lifecycleFd.Close()
			m.lifecycleFd = nil
		}
		if m.symlinkCleanup != nil {
			m.symlinkCleanup()
			m.symlinkCleanup = nil
		}
	}

	vshdBin := filepath.Join(fsDirLibexec, "vshd")
	tsBin := filepath.Join(fsDirLibexec, "ts")
	sockDir := filepath.Dir(controlSocket) // /run/thundersnap
	if err := os.MkdirAll(sockDir, 0755); err != nil {
		return "", fmt.Errorf("create host vshd socket dir: %w", err)
	}

	// Unix socket paths are limited to 107 bytes (108 minus null terminator).
	// If the path would be too long (common in e2e tests with long temp dirs),
	// create a symlink from /tmp to the socket directory and use the short path.
	sockName := "host-vshd.sock"
	sockPath = filepath.Join(sockDir, sockName)
	if len(sockPath) > maxUnixSocketPath {
		shortDir, cleanup, err := shortSocketDir(sockDir)
		if err != nil {
			return "", fmt.Errorf("create short socket path: %w", err)
		}
		m.symlinkCleanup = cleanup
		sockPath = filepath.Join(shortDir, sockName)
		log.Printf("using short socket path %s (original dir too long)", sockPath)
	}
	os.Remove(sockPath)

	// Create a pipe for lifecycle management: vshd monitors the read end and
	// exits when it closes. We keep the write end open; when thundersnapd exits
	// (or crashes), the write end closes and vshd exits instead of orphaning.
	lifecycleR, lifecycleW, err := os.Pipe()
	if err != nil {
		return "", fmt.Errorf("create lifecycle pipe: %w", err)
	}

	// Pass the daemon's cgroup parent so host vshd applies the same per-session
	// memory/pids/cpu limits the daemon used to apply itself, preserving
	// fork-bomb/OOM protection now that the session child is spawned by vshd.
	// A nested daemon may have the cgroup hierarchy deliberately hidden while
	// already confined by its outer container; in that case its children inherit
	// the outer cgroup and it cannot create nested leaves itself.
	// The lifecycle fd is passed as fd 3 (ExtraFiles[0]).
	args := []string{
		"--unix=" + sockPath,
		"--ts=" + tsBin,
		"--lifecycle-fd=3",
		"--cgroup-parent=" + cgroupManager.ParentName(),
	}
	cmd := exec.Command(vshdBin, args...)
	cmd.ExtraFiles = []*os.File{lifecycleR}
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		lifecycleR.Close()
		lifecycleW.Close()
		return "", fmt.Errorf("start host vshd: %w", err)
	}

	// Close the read end in the parent - vshd has its own copy now.
	lifecycleR.Close()

	// Wait for the socket to appear (up to ~5s) so the first dial does not race
	// vshd's listen.
	for i := 0; i < 50; i++ {
		if _, statErr := os.Stat(sockPath); statErr == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	m.cmd = cmd
	m.sockPath = sockPath
	m.lifecycleFd = lifecycleW
	log.Printf("host vshd started (pid %d) listening on %s with lifecycle fd", cmd.Process.Pid, sockPath)
	return sockPath, nil
}

func main() {
	activate := getopt.BoolLong("activate", 0, "Print the Tailscale auth URL and wait for login to complete")
	showStatus := getopt.BoolLong("status", 0, "Print the current server status and exit")
	forceReauth := getopt.BoolLong("force-reauth", 0, "Force re-authentication with Tailscale")
	hostname := getopt.StringLong("hostname", 0, "thundersnap", "Tailscale hostname for this server")
	stateDir := getopt.StringLong("state-dir", 0, "/var/lib/thundersnap", "Directory to store Tailscale state")
	flagDataDir = getopt.StringLong("data-dir", 0, "/var/lib/thundersnap", "Directory holding all thundersnap data (live filesystems in <data-dir>/fs and base snapshots in <data-dir>/snaps)")
	flagVmDir = getopt.StringLong("vm-dir", 0, "", "Directory containing cloud-hypervisor and vmlinux (default: <exe-dir>/vm)")
	flagLibexecDir = getopt.StringLong("libexec-dir", 0, "", "Directory containing helper binaries like ts and vshd (default: <exe-dir>)")
	flagPolicyPath = getopt.StringLong("policy", 0, "", "Path to policy file (required)")
	flagMesh = getopt.BoolLong("mesh", 0, "Enable mesh discovery: ping other thundersnap nodes and serve /bupdate/")
	flagNfsd = getopt.BoolLong("nfsd", 0, "Enable NFSv4 server to export the snaps directory")
	flagNfsPort = getopt.IntLong("nfs-port", 0, 2049, "Port for NFSv4 server")
	flagForwardMaxConns = getopt.IntLong("forward-max-conns", 0, 1024, "Maximum simultaneous localhost-forwarded TCP connections (tailnet ports >= 1024); 0 disables the limit")
	autorun := getopt.BoolLong("autorun", 0, "Run configured autorun commands")
	*autorun = true
	testListen := getopt.StringLong("test-listen", 0, "", "Test mode: listen on this local TCP address (e.g. 127.0.0.1:2222) instead of tsnet")
	testUser := getopt.StringLong("test-user", 0, "", "Test mode: use this identity for all SSH connections (e.g. test@example.com)")
	testHTTPListen := getopt.StringLong("test-http-listen", 0, "", "Test mode: also serve the HTTP mux (metrics, bupdate, MCP) on this local TCP address (e.g. 127.0.0.1:7575)")
	testForwardListen := getopt.StringLong("test-forward-listen", 0, "", "Test mode: listen on this local TCP address and forward each connection to the host loopback on the same port (models the tsnet fallback forwarder)")
	showVersion := getopt.BoolLong("version", 0, "Print version and exit")
	getopt.Parse()

	if *showVersion {
		fmt.Printf("thundersnapd %s\n", version.String())
		return
	}

	// Set up the state directory now (rather than further down) since the
	// auth-url and status file paths, derived from it below, are needed by
	// the --activate/--status client modes too.
	if *stateDir == "" {
		log.Fatalf("-state-dir is required")
	}
	if err := os.MkdirAll(*stateDir, 0700); err != nil {
		log.Fatalf("Failed to create state directory: %v", err)
	}
	authURLFile = filepath.Join(*stateDir, "auth-url")
	statusFile = filepath.Join(*stateDir, "status")

	if *activate {
		runActivate()
		return
	}

	if *showStatus {
		runStatus()
		return
	}

	if *forceReauth {
		runForceReauth()
		return
	}

	if *flagDataDir == "" {
		log.Fatalf("-data-dir is required")
	}
	// Derive the live-filesystem and snapshot directories from the single
	// --data-dir. Keeping them as separate internal variables avoids touching
	// the many call sites that already use fs-dir/snaps-dir paths, and
	// guarantees both live on the same btrfs filesystem.
	fsDir, snapsDir := deriveDataDirs(*flagDataDir)
	flagFsDir = &fsDir
	flagSnapsDir = &snapsDir
	if *flagPolicyPath == "" {
		log.Fatalf("-policy is required")
	}

	// Load policy file
	var err error
	globalPolicy, err = LoadPolicyFile(*flagPolicyPath)
	if err != nil {
		fatalWithStatus("Failed to load policy file: %v", err)
	}
	log.Printf("Loaded policy with %d grants", len(globalPolicy.Grants))

	// Allow user namespace creation inside containers. Some Debian/Ubuntu
	// kernels restrict CLONE_NEWUSER via AppArmor policy or sysctls, which
	// breaks tools like passt (used for VM networking) that need user
	// namespaces for sandboxing. We write to the relevant sysctls here, on
	// the host, before any containers are started.
	//
	// Security analysis: allowing CLONE_NEWUSER inside thundersnap containers
	// is safe because container users are already root (the container uses
	// chroot + capability dropping, not user-namespace-based isolation). A
	// user namespace gives them nothing they don't already have. The only
	// thing it adds is the ability for programs inside the container (like
	// passt) to sandbox themselves further, which is a security improvement,
	// not a regression.
	//
	// TODO(container-isolation): For hardened isolation levels in the future,
	// we may want to BLOCK CLONE_NEWUSER again (or use user namespaces FOR
	// the container itself, mapping container-root to an unprivileged host
	// UID). The current approach is appropriate for the development/nested-
	// thundersnap use case where the container user is trusted.
	enableUserNamespaces()

	// Verify both directories are on btrfs and on the same filesystem
	if err := checkBtrfsFilesystems(*flagFsDir, *flagSnapsDir); err != nil {
		fatalWithStatus("%v", err)
	}

	// Set default vm-dir and libexec-dir relative to executable
	// (must be done before setupFsDirLibexec)
	exe, err := os.Executable()
	if err != nil {
		log.Fatalf("Failed to get executable path: %v", err)
	}
	if *flagVmDir == "" {
		*flagVmDir = filepath.Join(filepath.Dir(exe), "vm")
	}
	if *flagLibexecDir == "" {
		*flagLibexecDir = filepath.Dir(exe)
	}

	// Set up fs-dir/libexec directory with copies of binaries.
	// This ensures binaries are on the same btrfs filesystem as frames,
	// allowing reflink copies to work even when the original libexec-dir
	// is on a different filesystem.
	if err := setupFsDirLibexec(); err != nil {
		fatalWithStatus("Failed to set up fs-dir libexec: %v", err)
	}

	if err := initRuntimeDir(); err != nil {
		log.Fatalf("initialize runtime directory: %v", err)
	}

	// Initialize ref and frame stores for the new UUID-based API. These are
	// per-user: a per-user refs.Store appends "refs/<user>" and a per-user
	// frames.Store appends "fs/<user>", so both are rooted at the data dir
	// (NOT the fs dir, which would double the "fs" component).
	initRefStore(*flagDataDir)
	initFrameStore(*flagDataDir)

	// Start the single background snap-indexing worker (see snapqueue.go).
	initSnapQueue()

	// Initialize the autorun manager and start any configured processes unless
	// this daemon is sharing its data directory with the daemon that owns them.
	if *autorun {
		initAutorunManager(*flagDataDir)
		defer shutdownAutorunManager()
	} else {
		log.Printf("Autorun process management disabled")
	}

	// In test mode (--test-listen), skip tsnet and listen on local TCP.
	// testModeUser will be used for identity instead of WhoIs.
	if *testListen != "" {
		if *testUser == "" {
			log.Fatalf("--test-listen requires --test-user")
		}
		testModeUser = *testUser
		log.Printf("TEST MODE: listening on %s as user %q", *testListen, testModeUser)
		runTestMode(*testListen, *testHTTPListen, *testForwardListen, *stateDir)
		return
	}

	// Create tsnet server
	srv := &tsnet.Server{
		Hostname: *hostname,
		Dir:      *stateDir,
		UserLogf: func(format string, a ...any) {
			msg := fmt.Sprintf(format, a...)
			log.Print(msg)
			// If the log contains an auth URL, write it to a file so
			// "thundersnapd --activate" can read and display it.
			// Also write status file to indicate we're waiting for auth.
			const prefix = "or go to: "
			if idx := strings.Index(msg, prefix); idx != -1 {
				url := strings.TrimSpace(msg[idx+len(prefix):])
				if url != "" {
					os.WriteFile(authURLFile, []byte(url+"\n"), 0600)
					writeStatusWaitingForAuth(url)
				}
			}
		},
	}
	defer srv.Close()

	// Start the tsnet server and wait for it to be ready
	log.Printf("Starting tsnet server with hostname %q...", *hostname)
	status, err := srv.Up(context.Background())
	if err != nil {
		fatalWithStatus("Failed to start tsnet server: %v", err)
	}
	// Auth is complete; remove the auth URL file if it was written.
	os.Remove(authURLFile)
	log.Printf("tsnet server is up! Tailscale IP: %v", status.TailscaleIPs)

	// Store the tsnet hostname (FQDN) globally for VM sessions
	if status.Self != nil && status.Self.DNSName != "" {
		globalTsnetHostnameMu.Lock()
		globalTsnetHostname = strings.TrimSuffix(status.Self.DNSName, ".")
		globalTsnetHostnameMu.Unlock()
		log.Printf("tsnet hostname: %s", globalTsnetHostname)
	}

	// Listen on port 22 for SSH connections
	ln, err := srv.Listen("tcp", ":22")
	if err != nil {
		fatalWithStatus("Failed to listen on :22: %v", err)
	}
	defer ln.Close()

	log.Printf("SSH server listening on port 22")

	// Forward any tailnet TCP flow to a port >= 1024 that is not claimed by a
	// listener above (22, 7575, 111, NFS all use srv.Listen) to the host's
	// loopback interface on the same port. This mirrors tsnet's netstack
	// forwardTCP path (dial-before-accept so a refused loopback port is
	// reflected back as a TCP RST) but is exposed here through the supported
	// tsnet fallback-handler API.
	srv.RegisterFallbackTCPHandler(localhostForwardHandler())

	// Ensure SSH host key exists
	hostKeyPath := filepath.Join(*stateDir, "ssh_host_ed25519_key")
	if err := ensureHostKey(hostKeyPath); err != nil {
		log.Fatalf("Failed to ensure host key: %v", err)
	}

	// Get the LocalClient to look up peer info
	lc, err := srv.LocalClient()
	if err != nil {
		log.Fatalf("Failed to get LocalClient: %v", err)
	}

	// Ensure the hostname is set with the control server.
	// When the node already has state, tsnet.Server.Hostname only affects the initial
	// registration. We need to call EditPrefs to update the hostname for existing nodes.
	if _, err := lc.EditPrefs(context.Background(), &ipn.MaskedPrefs{
		Prefs:       ipn.Prefs{Hostname: *hostname},
		HostnameSet: true,
	}); err != nil {
		log.Printf("Warning: failed to set hostname via EditPrefs: %v", err)
	} else {
		log.Printf("Hostname set to %q via EditPrefs", *hostname)
	}

	// Write status file with current server info
	writeStatusFile(status)

	// Start admin control socket for local commands like --force-reauth
	go startAdminControlSocket(lc)

	// Create SSH server with gliderlabs/ssh and persistent host key
	sshServer := newSSHServer(lc)

	// Load the persistent host key
	if err := ssh.HostKeyFile(hostKeyPath)(sshServer); err != nil {
		log.Fatalf("Failed to load host key: %v", err)
	}

	// Start HTTP server on port 7575 for mesh discovery and bupdate
	httpLn, err := srv.Listen("tcp", ":7575")
	if err != nil {
		log.Fatalf("Failed to listen on :7575: %v", err)
	}
	defer httpLn.Close()

	// Get our own FQDN for mesh pings
	status, err = srv.Up(context.Background())
	if err != nil {
		log.Fatalf("Failed to get status: %v", err)
	}
	myFQDN := ""
	if status.Self != nil && status.Self.DNSName != "" {
		myFQDN = strings.TrimSuffix(status.Self.DNSName, ".")
	}

	meshState := newMeshState(myFQDN)
	globalMeshState = meshState // Set global for control socket access
	// Wire the tsnet-dialing HTTP client into the mesh state so that mesh
	// lookups (who-has, download-snap) reach peers over the tailnet, not the
	// host stack. The host stack cannot resolve/route *.ts.net addresses
	// when tsnet runs in userspace mode, so a plain http.DefaultClient would
	// silently fail (connection refused -> treated as "peer doesn't have
	// the snap"). The ping loop and all mesh fetch paths share this one
	// client. See meshState.meshHTTPClient.
	meshState.httpClient = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return srv.Dial(ctx, network, addr)
			},
		},
		Timeout: 10 * time.Second,
	}
	httpMux := http.NewServeMux()

	// Mesh discovery endpoint
	httpMux.HandleFunc("/ts/ping", meshState.handleTsPing)

	// List of known servers (JSON)
	httpMux.HandleFunc("/ts/servers.json", meshState.handleServersJSON)

	// Web UI showing connected hosts
	httpMux.HandleFunc("/", meshState.handleIndex)

	// File server for bupdate (serves -snaps-dir contents)
	bupdateServer := &bupdateFileServer{root: *flagSnapsDir}
	httpMux.Handle("/bupdate/", http.StripPrefix("/bupdate", bupdateServer))

	// Prometheus metrics endpoint (OS-level + thundersnap counts).
	registerMetrics(httpMux, *flagFsDir, *flagSnapsDir)

	// MCP sandbox endpoint (jobs/view/create_file/str_replace/list_frames).
	// See mcp.go.
	mountMCP(httpMux)

	httpServer := &http.Server{Handler: httpMux}
	go func() {
		log.Printf("HTTP server listening on port 7575")
		if err := httpServer.Serve(httpLn); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	// Start mesh ping loop if enabled
	if *flagMesh {
		go meshState.pingLoop(context.Background(), srv, lc)
	}

	// Start NFSv3 server if enabled
	if *flagNfsd {
		// Start portmapper on port 111 so clients can discover NFS/MOUNT ports
		pmLn, err := srv.Listen("tcp", ":111")
		if err != nil {
			log.Fatalf("Failed to listen on portmapper port 111: %v", err)
		}
		defer pmLn.Close()

		// Also listen on UDP for portmapper (required by some clients)
		pmUDP, err := srv.ListenPacket("udp", ":111")
		if err != nil {
			log.Fatalf("Failed to listen on UDP portmapper: %v", err)
		}
		defer pmUDP.Close()
		log.Printf("UDP portmapper listening on %v", pmUDP.LocalAddr())

		startPortmapper(pmLn, pmUDP, *flagNfsPort)

		// Start NFS server
		nfsLn, err := srv.Listen("tcp", fmt.Sprintf(":%d", *flagNfsPort))
		if err != nil {
			log.Fatalf("Failed to listen on NFS port %d: %v", *flagNfsPort, err)
		}
		defer nfsLn.Close()

		nfsSrv, err := startNFSServer(*flagSnapsDir, nfsLn)
		if err != nil {
			log.Fatalf("Failed to start NFS server: %v", err)
		}
		go func() {
			log.Printf("NFSv3 server listening on tsnet port %d", *flagNfsPort)
			if err := nfsSrv.Serve(); err != nil {
				log.Printf("NFS server error: %v", err)
			}
		}()
	}

	log.Printf("Waiting for SSH connections...")

	// Serve SSH connections
	if err := sshServer.Serve(ln); err != nil {
		log.Fatalf("SSH server error: %v", err)
	}
}

// runTestMode runs the daemon in test mode: listening on a local TCP port
// instead of tsnet, using testModeUser for identity. This enables e2e tests
// to connect via SSH without a real Tailscale network.
func runTestMode(listenAddr, httpListenAddr, forwardListenAddr, stateDir string) {
	// In test mode, use stateDir for the control socket instead of /run/thundersnap
	// so each test daemon instance has its own socket path.
	controlSocket = filepath.Join(stateDir, "control.sock")

	// Ensure SSH host key exists
	hostKeyPath := filepath.Join(stateDir, "ssh_host_ed25519_key")
	if err := ensureHostKey(hostKeyPath); err != nil {
		log.Fatalf("Failed to ensure host key: %v", err)
	}

	// Listen on local TCP
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatalf("Failed to listen on %s: %v", listenAddr, err)
	}
	defer ln.Close()

	log.Printf("SSH server listening on %s (test mode)", listenAddr)

	// Optionally serve a forward-listener that forwards each accepted
	// connection to the host loopback on the same port. Because test mode has
	// no tailnet address, the "tailnet side" is modeled by binding this
	// listener to one loopback address (e.g. 127.0.0.2) while the backend
	// binds plain localhost (127.0.0.1), exercising the same dialLoopback and
	// proxyTCP code paths used by the real tsnet fallback handler.
	if forwardListenAddr != "" {
		forwardLn, err := net.Listen("tcp", forwardListenAddr)
		if err != nil {
			log.Fatalf("Failed to listen on %s: %v", forwardListenAddr, err)
		}
		defer forwardLn.Close()
		go serveTestForwardListener(forwardLn)
		log.Printf("Forward listener listening on %s (test mode)", forwardListenAddr)
	}

	// Optionally serve the HTTP mux (metrics, bupdate, MCP) on a second local
	// port. This is what gives the previously-untested HTTP handlers — and the
	// MCP endpoint — e2e coverage. The mesh handlers are mounted with an
	// empty-FQDN meshState (no tsnet in test mode); the tsnet-coupled ping loop
	// is simply not started, so they serve stale/empty mesh data, which is fine
	// for coverage purposes. The MCP and metrics/bupdate handlers are fully
	// functional.
	if httpListenAddr != "" {
		httpLn, err := net.Listen("tcp", httpListenAddr)
		if err != nil {
			log.Fatalf("Failed to listen on %s: %v", httpListenAddr, err)
		}
		defer httpLn.Close()

		testMux := buildTestHTTPMux()
		go func() {
			log.Printf("HTTP mux listening on %s (test mode)", httpListenAddr)
			if err := (&http.Server{Handler: testMux}).Serve(httpLn); err != nil && err != http.ErrServerClosed {
				log.Printf("HTTP server error: %v", err)
			}
		}()
	}

	// Create SSH server (no LocalClient needed - testModeUser is set)
	sshServer := newSSHServer(nil)

	// Load the persistent host key
	if err := ssh.HostKeyFile(hostKeyPath)(sshServer); err != nil {
		log.Fatalf("Failed to load host key: %v", err)
	}

	// Serve SSH connections
	log.Printf("Waiting for SSH connections...")
	if err := sshServer.Serve(ln); err != nil {
		log.Fatalf("SSH server error: %v", err)
	}
}

// buildTestHTTPMux builds the HTTP mux used in test mode. It mirrors the
// production httpMux for the handlers that do not require tsnet: metrics,
// bupdate, and MCP. The mesh handlers are mounted with an empty-FQDN
// meshState so they at least respond (the ping loop that populates them is
// not started in test mode). This gives the existing-but-untested HTTP
// handlers coverage alongside the MCP endpoint.
func buildTestHTTPMux() *http.ServeMux {
	mux := http.NewServeMux()

	meshState := newMeshState("") // no FQDN in test mode
	globalMeshState = meshState   // so the control-socket path works if hit
	mux.HandleFunc("/ts/ping", meshState.handleTsPing)
	mux.HandleFunc("/ts/servers.json", meshState.handleServersJSON)
	mux.HandleFunc("/", meshState.handleIndex)

	bupdateServer := &bupdateFileServer{root: *flagSnapsDir}
	mux.Handle("/bupdate/", http.StripPrefix("/bupdate", bupdateServer))

	registerMetrics(mux, *flagFsDir, *flagSnapsDir)

	mountMCP(mux)

	return mux
}

// newSSHServer creates an SSH server with the standard handler configuration.
// The LocalClient lc may be nil in test mode (when testModeUser is set).
func newSSHServer(lc *tailscale.LocalClient) *ssh.Server {
	forwardHandler := &ssh.ForwardedTCPHandler{}
	return &ssh.Server{
		Handler: func(s ssh.Session) {
			log.Printf("New SSH session from %s (user: %s)", s.RemoteAddr(), s.User())

			// Look up the Tailscale identity of the connecting peer.
			// In test mode (--test-user), use the configured test user.
			var who *apitype.WhoIsResponse
			tailscaleUser := "unknown"
			if testModeUser != "" {
				tailscaleUser = testModeUser
				// In test mode, who stays nil and we use DefaultCap
			} else {
				who = getWhoIs(s.Context(), lc, s.RemoteAddr().String())
				if who != nil {
					if who.Node != nil && len(who.Node.Tags) > 0 {
						tailscaleUser = fmt.Sprintf("tags: %s", strings.Join(who.Node.Tags, ", "))
					} else if who.UserProfile != nil && who.UserProfile.LoginName != "" {
						tailscaleUser = who.UserProfile.LoginName
					}
				}
			}

			// Authentication/policy use the principal. Persistent frame/ref state
			// uses the independently configured workspace namespace.
			cap := ResolveCap(who, globalPolicy)
			namespace := globalPolicy.NamespaceForPrincipal(tailscaleUser)
			log.Printf("Resolved principal %s to namespace %s: role=%s isolation=%s", tailscaleUser, namespace, cap.Role, cap.Isolation)

			// Helper to log error to both server log and client
			logErr := func(format string, args ...any) {
				msg := fmt.Sprintf(format, args...)
				log.Print(msg)
				fmt.Fprintf(s, "* Error: %s\r\n", msg)
			}

			// Parse SSH username to extract target user and frame name.
			// See parseSSHUser for format documentation.
			parsedIsolation, vmxIsolation, targetUser, frameName := parseSSHUser(s.User())
			// A bare SSH login arrives with the Tailscale principal as the SSH
			// username. Treat it as the selected namespace's default frame.
			if frameName == tailscaleUser {
				frameName = namespace
			}
			if parsedIsolation != "container" {
				cap.Isolation = parsedIsolation
			}

			// Resolve the frame name to its canonical fs/<user>/<uuid> path via
			// the user's ref store solely to choose the Unix user shown in the
			// greeting. Resolution errors (e.g. an unknown frame name) are
			// ignored here and surfaced authoritatively by the session function
			// below; the greeting just falls back to the requested target user.
			runAsUser := targetUser
			if rootFS, _, rerr := resolveFrameRootFS(namespace, frameName); rerr == nil {
				runAsUser = selectTargetUser(rootFS, targetUser)
			}

			// Only greet the user in interactive mode. When a subcommand is
			// supplied (e.g. `ssh host -- some-cmd`, scp, rsync) the greeting
			// would corrupt the program's output, so suppress it.
			interactive := isInteractiveSession(s.RawCommand())
			greet := func(format string, args ...any) {
				if interactive {
					fmt.Fprintf(s.Stderr(), format, args...)
				}
			}

			// Route based on isolation level
			switch cap.Isolation {
			case "vmx":
				if frameName == "" {
					// Direct shell into outer VM
					greet("* Hello <%s>, connecting you to outer VM <%s>\r\n", tailscaleUser, vmxIsolation)
					if err := runVMXOuterShell(s, namespace, vmxIsolation, targetUser, logErr); err != nil {
						logErr("VMX outer shell failed: %v", err)
						s.Exit(1)
					}
				} else {
					// Container inside VM
					greet("* Hello <%s>, connecting you to <%s> in <%s> (VMX/%s)\r\n", tailscaleUser, runAsUser, frameName, vmxIsolation)
					if err := runVMXSession(s, namespace, vmxIsolation, frameName, targetUser, logErr); err != nil {
						logErr("VMX session failed: %v", err)
						s.Exit(1)
					}
				}
			default:
				// "container" is the default; "none" (no host isolation) takes
				// the same code path and differs only in the greeting suffix.
				suffix := ""
				if cap.Isolation == "none" {
					suffix = " (no isolation)"
				}
				greet("* Hello <%s>, connecting you to <%s> in <%s>%s\r\n", tailscaleUser, runAsUser, frameName, suffix)
				if err := runContainerSession(s, namespace, frameName, targetUser, logErr); err != nil {
					logErr("Container session failed: %v", err)
					s.Exit(1)
				}
			}

			// TODO: Handle ephemeral cleanup if cap.Ephemeral is true
		},
		// No authentication required - Tailscale already authenticated the connection.
		// When both PasswordHandler and PublicKeyHandler are nil, gliderlabs/ssh
		// performs no client authentication.

		// Enable port forwarding
		LocalPortForwardingCallback: ssh.LocalPortForwardingCallback(func(ctx ssh.Context, dhost string, dport uint32) bool {
			log.Printf("Accepted local forward to %s:%d", dhost, dport)
			return true
		}),
		ReversePortForwardingCallback: ssh.ReversePortForwardingCallback(func(ctx ssh.Context, host string, port uint32) bool {
			log.Printf("Accepted reverse forward on %s:%d", host, port)
			return true
		}),
		RequestHandlers: map[string]ssh.RequestHandler{
			"tcpip-forward":        forwardHandler.HandleSSHRequest,
			"cancel-tcpip-forward": forwardHandler.HandleSSHRequest,
		},
		SubsystemHandlers: map[string]ssh.SubsystemHandler{
			"sftp": func(s ssh.Session) {
				// Handle SFTP subsystem by running sftp-server in the container.
				// This is invoked by modern scp (which uses SFTP by default).
				tailscaleUser := testModeUser
				if tailscaleUser == "" {
					tailscaleUser = getTailscaleUser(s.Context(), lc, s.RemoteAddr().String())
				}
				sshUser := s.User()

				// Parse user@container format
				targetUser := ""
				containerName := sshUser
				if idx := strings.Index(sshUser, "@"); idx != -1 {
					targetUser = sshUser[:idx]
					containerName = sshUser[idx+1:]
				}

				// Resolve the frame name in the principal's workspace namespace,
				// then set up the root filesystem (same as container sessions).
				namespace := globalPolicy.NamespaceForPrincipal(tailscaleUser)
				if containerName == tailscaleUser {
					containerName = namespace
				}
				rootFS, _, err := resolveFrameRootFS(namespace, containerName)
				if err != nil {
					log.Printf("SFTP session failed: %v", err)
					return
				}
				if err := prepareContainerRootFS(rootFS, ""); err != nil {
					log.Printf("SFTP session failed: %v", err)
					return
				}

				if err := runSFTPSession(s, rootFS, targetUser); err != nil {
					log.Printf("SFTP session failed: %v", err)
				}
			},
		},
	}
}

// tcpConnCloser abstracts independently closing a TCP connection's read and
// write halves, mirroring tsnet's internal tcpCloser used by its netstack
// forwardTCP. Both *net.TCPConn (the loopback backend) and *gonet.TCPConn (the
// tailnet client) satisfy it, so a proxy can propagate TCP half-closes.
type tcpConnCloser interface {
	CloseRead() error
	CloseWrite() error
}

// forwardDialTimeout bounds how long the loopback probe may block. The probe
// runs during tsnet SYN processing (before the tailnet TCP handshake is
// completed), so it must never block on a slow or hung localhost backend.
const forwardDialTimeout = 5 * time.Second

// forwardActiveConns counts in-flight localhost-forwarded TCP connections.
var forwardActiveConns atomic.Int64

// forwardMaxConns returns the configured connection limit, treating an unset
// or non-positive --forward-max-conns as "unlimited" (0).
func forwardMaxConns() int64 {
	if flagForwardMaxConns != nil && *flagForwardMaxConns > 0 {
		return int64(*flagForwardMaxConns)
	}
	return 0
}

// reserveForwardConn atomically reserves one slot, including while the backend
// dial is in progress. This prevents simultaneous SYNs from all observing the
// same available capacity. A successful reservation must be released exactly
// once by the caller.
func reserveForwardConn(max int64) bool {
	for {
		active := forwardActiveConns.Load()
		if max > 0 && active >= max {
			return false
		}
		if forwardActiveConns.CompareAndSwap(active, active+1) {
			return true
		}
	}
}

// localhostForwardHandler returns a tsnet fallback TCP handler that forwards
// tailnet connections destined for ports >= 1024 to the host's loopback
// interface on the same port. Ports below 1024 are left to existing behavior;
// ports owned by a registered tsnet listener (22, 7575, 111, NFS) never reach
// the fallback at all.
//
// The loopback dial is performed here, while tsnet is still processing the
// SYN. Returning (nil, true) makes tsnet send a TCP RST, which the client
// observes as "connection refused" — so a loopback port with no listener is
// faithfully reflected back to the Tailscale caller. Returning a non-nil
// handler completes the handshake and proxies the connection.
func localhostForwardHandler() func(src, dst netip.AddrPort) (func(net.Conn), bool) {
	return func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		if dst.Port() < 1024 {
			return nil, false // not our concern; preserve existing behavior
		}
		max := forwardMaxConns()
		if !reserveForwardConn(max) {
			log.Printf("localhost forward: rejecting %s -> %s: at connection limit %d", src, dst, max)
			return nil, true // RST -> connection refused
		}

		backend, err := dialLoopback(dst.Port())
		if err != nil {
			forwardActiveConns.Add(-1)
			log.Printf("localhost forward: %s -> %s: dial loopback: %v", src, dst, err)
			return nil, true // RST -> connection refused
		}

		return func(client net.Conn) {
			defer forwardActiveConns.Add(-1)
			proxyTCP(client, backend)
		}, true
	}
}

// dialLoopback dials the host's loopback interface on port, trying the IPv4
// loopback first and the IPv6 loopback second so a backend bound only to
// [::1]:port is still reachable.
func dialLoopback(port uint16) (net.Conn, error) {
	d := net.Dialer{Timeout: forwardDialTimeout}
	var lastErr error
	for _, host := range []string{"127.0.0.1", "::1"} {
		addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
		c, err := d.Dial("tcp", addr)
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// proxyTCP splices two established TCP connections in both directions with
// half-close propagation, mirroring tsnet's netstack forwardTCP. Each half
// closes the other side's write stream when it reaches EOF, so protocols that
// rely on FIN (HTTP and most line-oriented protocols) terminate correctly.
// Like tsnet, the per-half copy/close errors are ignored: connection resets
// during teardown are expected and not interesting to log.
func proxyTCP(client, backend net.Conn) {
	defer client.Close()
	defer backend.Close()

	clientCloser, clientIsCloser := client.(tcpConnCloser)
	backendCloser, backendIsCloser := backend.(tcpConnCloser)

	clientClosed := make(chan struct{})
	backendClosed := make(chan struct{})

	go func() {
		defer close(clientClosed)
		io.Copy(backend, client)
		if backendIsCloser {
			backendCloser.CloseWrite()
		}
		if clientIsCloser {
			clientCloser.CloseRead()
		}
	}()
	go func() {
		defer close(backendClosed)
		io.Copy(client, backend)
		if clientIsCloser {
			clientCloser.CloseWrite()
		}
		if backendIsCloser {
			backendCloser.CloseRead()
		}
	}()

	<-clientClosed
	<-backendClosed
}

// serveTestForwardListener serves the --test-forward-listen listener, used by
// e2e tests to exercise the forwarder without a real tailnet. Each accepted
// connection is forwarded to the host loopback on the same port, reusing the
// production dialLoopback/proxyTCP path and honoring --forward-max-conns.
func serveTestForwardListener(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("test forward listener: accept: %v", err)
			return
		}
		go func(c net.Conn) {
			max := forwardMaxConns()
			if !reserveForwardConn(max) {
				log.Printf("test forward listener: rejecting %s: at connection limit %d", c.RemoteAddr(), max)
				c.Close()
				return
			}
			defer forwardActiveConns.Add(-1)
			port := uint16(c.LocalAddr().(*net.TCPAddr).Port)
			backend, err := dialLoopback(port)
			if err != nil {
				log.Printf("test forward listener: %s -> loopback:%d: %v", c.RemoteAddr(), port, err)
				c.Close()
				return
			}
			proxyTCP(c, backend)
		}(conn)
	}
}

// runActivate implements the --activate client mode.
// It reads the auth URL file written by the running server, prints the URL,
// then polls until the file is deleted (meaning authentication completed).
func runActivate() {
	data, err := os.ReadFile(authURLFile)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "No auth URL found at %s.\nThe server may already be authenticated, or may not be running yet.\n", authURLFile)
			os.Exit(1)
		}
		var errno syscall.Errno
		if errors.As(err, &errno) {
			fmt.Fprintf(os.Stderr, "%s: %s\n", authURLFile, errno)
		} else {
			fmt.Fprintf(os.Stderr, "%s: %v\n", authURLFile, err)
		}
		fmt.Fprintf(os.Stderr, "Try running as root.\n")
		os.Exit(1)
	}

	url := strings.TrimSpace(string(data))
	if url == "" {
		fmt.Fprintf(os.Stderr, "Auth URL file %s is empty.\n", authURLFile)
		os.Exit(1)
	}

	fmt.Printf("To authenticate this node, visit:\n\n  %s\n\nWaiting for login to complete...\n", url)

	// Poll until the file is deleted (server removes it after successful auth).
	for {
		time.Sleep(1 * time.Second)
		if _, err := os.Stat(authURLFile); os.IsNotExist(err) {
			fmt.Println("Login complete.")
			return
		}
	}
}

// runStatus implements the --status client mode.
// It reads and prints the status file written by the running server.
func runStatus() {
	data, err := os.ReadFile(statusFile)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "No status file found at %s.\nThe server may not be running or not yet authenticated.\n", statusFile)
			os.Exit(1)
		}
		var errno syscall.Errno
		if errors.As(err, &errno) {
			fmt.Fprintf(os.Stderr, "%s: %s\n", statusFile, errno)
		} else {
			fmt.Fprintf(os.Stderr, "%s: %v\n", statusFile, err)
		}
		fmt.Fprintf(os.Stderr, "Try running as root.\n")
		os.Exit(1)
	}
	fmt.Print(string(data))
}

// runForceReauth implements the --force-reauth client mode.
// It connects to the control socket and requests re-authentication.
func runForceReauth() {
	conn, err := net.Dial("unix", controlSocket)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "Control socket not found at %s.\nThe server may not be running.\n", controlSocket)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Failed to connect to control socket: %v\n", err)
		os.Exit(1)
	}
	defer conn.Close()

	// Send reauth command
	fmt.Fprintln(conn, "reauth")

	// Read response
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read response: %v\n", err)
		os.Exit(1)
	}

	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "OK") {
		fmt.Println(line)
	} else {
		fmt.Fprintf(os.Stderr, "%s\n", line)
		os.Exit(1)
	}
}

// writeStatusContent writes content to the status file in --state-dir.
func writeStatusContent(content string) {
	if err := os.WriteFile(statusFile, []byte(content), 0644); err != nil {
		log.Printf("Warning: failed to write status file %s: %v", statusFile, err)
	}
}

// writeStatusFile writes the current server status to all status files.
func writeStatusFile(status *ipnstate.Status) {
	// Determine the logged-in identity (user login or tags)
	login := "unknown"
	if status.Self != nil {
		if status.Self.Tags != nil && status.Self.Tags.Len() > 0 {
			var tags []string
			for i := range status.Self.Tags.Len() {
				tags = append(tags, status.Self.Tags.At(i))
			}
			login = strings.Join(tags, ",")
		} else if status.Self.UserID != 0 {
			if user, ok := status.User[status.Self.UserID]; ok {
				login = user.LoginName
			}
		}
	}

	// Get the actual hostname from control server (DNSName without trailing dot)
	hostname := "unknown"
	if status.Self != nil && status.Self.DNSName != "" {
		hostname = strings.TrimSuffix(status.Self.DNSName, ".")
	}

	// Format IP addresses
	var ips []string
	for _, ip := range status.TailscaleIPs {
		ips = append(ips, ip.String())
	}

	// Build status content
	var buf strings.Builder
	buf.WriteString(fmt.Sprintf("state: %s\n", status.BackendState))
	buf.WriteString(fmt.Sprintf("hostname: %s\n", hostname))
	buf.WriteString(fmt.Sprintf("login: %s\n", login))
	buf.WriteString(fmt.Sprintf("tailscale-ips: %s\n", strings.Join(ips, " ")))

	writeStatusContent(buf.String())
}

// writeStatusWaitingForAuth writes a status file indicating auth is needed.
func writeStatusWaitingForAuth(authURL string) {
	var buf strings.Builder
	buf.WriteString("state: waiting_for_auth\n")
	buf.WriteString(fmt.Sprintf("auth_url: %s\n", authURL))
	writeStatusContent(buf.String())
}

// writeStatusError writes a fatal error to the status file before exiting.
func writeStatusError(errMsg string) {
	writeStatusContent(fmt.Sprintf("error: %s\n", errMsg))
}

// fatalWithStatus logs a fatal error, writes it to the status file, and exits.
func fatalWithStatus(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	writeStatusError(msg)
	log.Fatalf(format, a...)
}

// startAdminControlSocket starts a Unix socket for local admin commands.
func startAdminControlSocket(lc *tailscale.LocalClient) {
	// Remove any stale socket file
	os.Remove(controlSocket)

	// Ensure the directory exists
	if err := os.MkdirAll(filepath.Dir(controlSocket), 0755); err != nil {
		log.Printf("Warning: failed to create control socket directory: %v", err)
		return
	}

	ln, err := net.Listen("unix", controlSocket)
	if err != nil {
		log.Printf("Warning: failed to start admin control socket: %v", err)
		return
	}

	// Make socket accessible only to root
	if err := os.Chmod(controlSocket, 0600); err != nil {
		log.Printf("Warning: failed to chmod control socket: %v", err)
	}

	log.Printf("Admin control socket listening on %s", controlSocket)

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("Admin control socket accept error: %v", err)
			continue
		}
		go handleAdminConnection(conn, lc)
	}
}

// handleAdminConnection handles a single connection to the admin control socket.
func handleAdminConnection(conn net.Conn, lc *tailscale.LocalClient) {
	defer conn.Close()

	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		log.Printf("Admin control: failed to read command: %v", err)
		return
	}

	cmd := strings.TrimSpace(line)
	log.Printf("Admin control: received command: %s", cmd)

	switch cmd {
	case "reauth":
		if err := lc.StartLoginInteractive(context.Background()); err != nil {
			fmt.Fprintf(conn, "ERROR: %v\n", err)
			return
		}
		fmt.Fprintln(conn, "OK: re-authentication started, use --activate to complete")
	default:
		fmt.Fprintf(conn, "ERROR: unknown command: %s\n", cmd)
	}
}

// ensureHostKey ensures an SSH host key exists at the given path.
// If the file doesn't exist, generates a new ED25519 key pair and saves it.
// enableUserNamespaces writes to kernel sysctls to allow user namespace
// creation (CLONE_NEWUSER) from inside containers. This is needed because:
//
//   - passt (VM networking) creates a user namespace for sandboxing and dies
//     with EPERM if it can't.
//   - Other tools (podman, buildah, bubblewrap) also need user namespaces.
//
// On Debian/Ubuntu, two sysctls control this:
//
//   - kernel.unprivileged_userns_clone: 1 = allow unprivileged users to create
//     user namespaces (root can always do it when this is 0, but some kernels
//     also gate root on this).
//   - kernel.unprivileged_userns_apparmor_policy: 0 = don't apply AppArmor
//     restrictions to user namespace creation. When this is 1, AppArmor blocks
//     user namespace creation even for root unless the process's AppArmor
//     profile explicitly allows it.
//
// Both writes are best-effort: if the sysctl doesn't exist (non-Debian kernel)
// or is read-only, we log and continue. The sysctls are per-kernel, not
// per-container, so this write on the host affects all containers.
//
// TODO(container-isolation): For hardened isolation levels, consider blocking
// CLONE_NEWUSER again or using user namespaces FOR the container (mapping
// container-root to an unprivileged host UID) instead of allowing nested
// user namespace creation.
func enableUserNamespaces() {
	sysctls := []struct {
		path string
		val  string
	}{
		{"/proc/sys/kernel/unprivileged_userns_clone", "1"},
		{"/proc/sys/kernel/unprivileged_userns_apparmor_policy", "0"},
	}
	for _, s := range sysctls {
		if err := os.WriteFile(s.path, []byte(s.val), 0644); err != nil {
			if !os.IsNotExist(err) {
				log.Printf("warning: failed to set %s=%s: %v", s.path, s.val, err)
			}
			continue
		}
		log.Printf("Set %s=%s (user namespace creation enabled)", s.path, s.val)
	}
}

func ensureHostKey(keyPath string) error {
	// Check if key already exists
	if _, err := os.Stat(keyPath); err == nil {
		log.Printf("Using existing SSH host key: %s", keyPath)
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking host key: %w", err)
	}

	// Generate new ED25519 key pair
	log.Printf("Generating new SSH host key: %s", keyPath)
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generating ED25519 key: %w", err)
	}

	// Marshal the private key to OpenSSH PEM format
	pemBlock, err := gossh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		return fmt.Errorf("marshaling private key: %w", err)
	}

	// Write key file with restricted permissions
	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("creating host key file: %w", err)
	}
	defer keyFile.Close()

	if err := pem.Encode(keyFile, pemBlock); err != nil {
		return fmt.Errorf("writing host key: %w", err)
	}

	// Create signer to get fingerprint for logging
	sshPrivateKey, err := gossh.NewSignerFromKey(privateKey)
	if err != nil {
		return fmt.Errorf("creating SSH signer: %w", err)
	}

	log.Printf("SSH host key generated successfully (fingerprint: %s)", gossh.FingerprintSHA256(sshPrivateKey.PublicKey()))
	return nil
}

// getWhoIs looks up the full WhoIs response for the given remote address.
// Returns the WhoIs response, or nil if lookup fails.
func getWhoIs(ctx context.Context, lc *tailscale.LocalClient, remoteAddr string) *apitype.WhoIsResponse {
	// Parse the IP from the remote address (format is "ip:port")
	host := remoteAddr
	if idx := strings.LastIndex(remoteAddr, ":"); idx != -1 {
		host = remoteAddr[:idx]
	}
	// Handle IPv6 addresses wrapped in brackets
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")

	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}

	// Look up who owns this IP
	whois, err := lc.WhoIs(ctx, ip.String())
	if err != nil {
		return nil
	}

	return whois
}

// getTailscaleUser looks up the Tailscale identity for the given remote address.
// Returns the user's login name, or tags if it's a tagged node, or the IP if lookup fails.
// In test mode (--test-user set), returns the configured test user instead.
func getTailscaleUser(ctx context.Context, lc *tailscale.LocalClient, remoteAddr string) string {
	// In test mode, return the configured test user for all connections.
	if testModeUser != "" {
		return testModeUser
	}

	whois := getWhoIs(ctx, lc, remoteAddr)
	if whois == nil {
		return "unknown"
	}

	// If it's a tagged node, return the tags
	if whois.Node != nil && len(whois.Node.Tags) > 0 {
		return fmt.Sprintf("tags: %s", strings.Join(whois.Node.Tags, ", "))
	}

	// Return the user's login name
	if whois.UserProfile != nil && whois.UserProfile.LoginName != "" {
		return whois.UserProfile.LoginName
	}

	return "unknown"
}

// cgroupManager owns the per-instance parent cgroup and applies resource limits
// to container processes. The parent name embeds the daemon PID so multiple or
// nested instances on the same machine do not collide.
var cgroupManager = cgroup.New(fmt.Sprintf("thundersnap-%d", os.Getpid()))

// btrfsCreateSubvol creates a new empty btrfs subvolume at path.
func btrfsCreateSubvol(path string) error {
	return btrfsutil.CreateSubvol(path)
}

// btrfsSnapshot creates a btrfs snapshot of src at dst. When readonly is true
// the snapshot is created with -r (used for the immutable snaps-dir entries).
func btrfsSnapshot(src, dst string, readonly bool) error {
	return btrfsutil.Snapshot(src, dst, readonly)
}

// btrfsDeleteSubvol deletes the btrfs subvolume at path.
func btrfsDeleteSubvol(path string) error {
	return btrfsutil.DeleteSubvol(path)
}

// deriveDataDirs splits the single --data-dir into the live-filesystem
// ("<dataDir>/fs") and snapshot ("<dataDir>/snaps") directories. Both are
// children of the same data dir, which is what guarantees they land on the
// same btrfs filesystem (load-bearing for the same-filesystem snapshot check).
func deriveDataDirs(dataDir string) (fsDir, snapsDir string) {
	return filepath.Join(dataDir, "fs"), filepath.Join(dataDir, "snaps")
}

// sanitizeForPath replaces characters that are unsafe for filesystem paths.
func sanitizeForPath(s string) string {
	// Replace / and null bytes, and collapse multiple replacements
	replacer := strings.NewReplacer(
		"/", "_",
		"\x00", "_",
		"..", "_",
	)
	result := replacer.Replace(s)
	// Also handle leading dots to prevent hidden directories
	result = strings.TrimLeft(result, ".")
	if result == "" {
		result = "_"
	}
	return result
}

// namespaceFromRootFS extracts the namespace from a frame rootFS path of the
// form <fsDir>/<namespace>/<uuid>. An error is returned when there are fewer
// than two relative path components.
func namespaceFromRootFS(rootFS string) (string, error) {
	rootFSRel, _ := filepath.Rel(*flagFsDir, rootFS)
	parts := strings.Split(rootFSRel, string(filepath.Separator))
	if len(parts) < 2 {
		return "", fmt.Errorf("cannot determine namespace from rootFS path")
	}
	return parts[0], nil
}

// frameUUIDFromRootFS extracts the frame UUID from a frame's rootFS path, which
// has the shape "<fsDir>/<namespace>/<uuid>". The UUID is the second path
// component relative to flagFsDir; an error is returned when the relative path
// has fewer than two components or the UUID cannot be parsed.
func frameUUIDFromRootFS(rootFS string) (frameid.ID, error) {
	rootFSRel, _ := filepath.Rel(*flagFsDir, rootFS)
	parts := strings.Split(rootFSRel, string(filepath.Separator))
	if len(parts) < 2 {
		return frameid.Nil, fmt.Errorf("cannot determine frame UUID from rootFS path")
	}
	uuid, err := frameid.Parse(parts[1])
	if err != nil {
		return frameid.Nil, fmt.Errorf("invalid frame UUID in rootFS path: %w", err)
	}
	return uuid, nil
}

// stripDomain removes the @domain part from a username (e.g., "user@example.com" -> "user")
func stripDomain(s string) string {
	if idx := strings.Index(s, "@"); idx != -1 {
		return s[:idx]
	}
	return s
}

// parseSSHUser parses an SSH username into isolation mode and frame information.
// Returns (isolation, vmxIsolation, targetUser, frameName).
//
// Formats:
//   - <user>@vmx/<isolation>/<frame>  - container inside named VM, as user
//   - vmx/<isolation>/<user>@<frame>  - same, alternate syntax
//   - vmx/<isolation>/<frame>         - container inside named VM
//   - <user>@vmx/<isolation>          - shell into outer VM, as user
//   - vmx/<isolation>                 - shell into outer VM directly
//   - <user>@vm/<frame>               - sugar for vmx/default/<frame>, as user
//   - vm/<user>@<frame>               - same, alternate syntax
//   - vm/<frame>                      - sugar for vmx/default/<frame>
//   - <user>@<frame>                  - container as user
//   - <frame>                         - container (default)
//
// isInteractiveSession reports whether an SSH session is interactive (a login
// shell) rather than a subcommand invocation. rawCommand is the raw command
// string from the SSH session (ssh.Session.RawCommand): it is empty for an
// interactive shell and non-empty when a command was supplied (e.g.
// `ssh host -- cmd`, scp, or rsync). The greeting banner is only shown for
// interactive sessions, since printing it would corrupt subcommand output.
func isInteractiveSession(rawCommand string) bool {
	return rawCommand == ""
}

func parseSSHUser(sshUser string) (isolation, vmxIsolation, targetUser, frameName string) {
	isolation = "container"

	// First, check if there's a user@ prefix before the mode prefix (vmx/ or vm/)
	// This handles cases like "root@vmx/dev/frame" or "root@vm/frame"
	var modePrefix string
	if idx := strings.Index(sshUser, "@"); idx != -1 {
		afterAt := sshUser[idx+1:]
		if strings.HasPrefix(afterAt, "vmx/") || strings.HasPrefix(afterAt, "vm/") {
			targetUser = sshUser[:idx]
			sshUser = afterAt
		}
	}

	// Check for vmx/ prefix (containers inside named VMs)
	if strings.HasPrefix(sshUser, "vmx/") {
		isolation = "vmx"
		rest := strings.TrimPrefix(sshUser, "vmx/")
		if slashIdx := strings.Index(rest, "/"); slashIdx >= 0 {
			vmxIsolation = rest[:slashIdx]
			modePrefix = rest[slashIdx+1:] // frame name (may be empty for outer shell)
		} else {
			vmxIsolation = rest
			modePrefix = "" // direct shell into outer VM
		}
	} else if strings.HasPrefix(sshUser, "vm/") {
		// Legacy support: vm/<frame> becomes vmx/default/<frame>
		isolation = "vmx"
		vmxIsolation = "default"
		modePrefix = strings.TrimPrefix(sshUser, "vm/")
	} else {
		// No mode prefix, just frame name (possibly with user@)
		modePrefix = sshUser
	}

	// Parse optional user prefix in frame: <user>@<name> or <name>
	// (only if we didn't already extract user from before the mode prefix)
	frameName = modePrefix
	if targetUser == "" {
		if idx := strings.Index(modePrefix, "@"); idx != -1 {
			targetUser = modePrefix[:idx]
			frameName = modePrefix[idx+1:]
		}
	}

	return isolation, vmxIsolation, targetUser, frameName
}

// selectTargetUser determines which Unix user to run as in a container/VM.
// If targetUser is non-empty, it's used directly (caller specified it).
// Otherwise, auto-detect:
//  1. Check if "ubuntu" user's home exists -> use ubuntu
//  2. Ensure "user" exists in /etc/passwd (add if missing, with home=/home)
//  3. If user's home directory exists -> use user
//  4. Fall back to root
func selectTargetUser(rootFS, targetUser string) string {
	if targetUser != "" {
		return targetUser
	}

	// First check for ubuntu user (legacy behavior)
	ubuntuHome := filepath.Join(rootFS, "home", "ubuntu")
	if info, err := os.Stat(ubuntuHome); err == nil && info.IsDir() {
		return "ubuntu"
	}

	// Ensure "user" exists in /etc/passwd, adding it if necessary.
	// This returns the home directory from passwd (e.g., "/home" for new entries).
	userHome, err := tsm.EnsureUserInPasswd(rootFS)
	if err != nil {
		log.Printf("Warning: failed to ensure user in passwd: %v", err)
	}

	// If we have a home path, check if it exists in the rootfs
	if userHome != "" {
		// userHome is absolute (e.g., "/home"), join with rootFS
		homePath := filepath.Join(rootFS, userHome)
		if info, err := os.Stat(homePath); err == nil && info.IsDir() {
			return "user"
		}
	}

	return "root"
}

// resolveSFTPStartDir picks the container-relative directory an SFTP (scp)
// session starts in. Relative filenames from `scp host:relpath` resolve
// against this directory (via sftp.WithStartDirectory), so it MUST be a
// directory that actually exists in the frame.
//
// thundersnap's shared home is /home: ensureFrameFS always creates it as a
// subvolume (empty or cloned) chowned to the thundersnap user, and an SSH
// login as the default "user" account starts there. That makes /home the
// natural default for scp uploads. A looked-up per-user home (e.g. ubuntu's
// /home/ubuntu) is preferred when it actually exists in the rootfs. root's
// /root is deliberately skipped: users expect `scp host:file` to land in the
// shared /home (where `ssh host` puts them as the default user), not in
// root's dotfile directory, and a bare `scp host:relpath` should not require
// the user to know whether the frame has an /etc/passwd root entry.
//
// The old code hardcoded "/home/user" as the default, which never exists in
// a thundersnap frame (the home subvolume is /home, not /home/user): for a
// passwd-less nil:nil:nil frame connected to as root@, LookupUser returned
// nil and homeDir stayed "/home/user", so every relative scp failed with
// ENOENT. On a real image LookupUser("root") returned /root, so scp landed
// in /root instead of /home.
//
// userInfo is the already-resolved user info for runAsUser (the caller does
// the LookupUser so it can reuse it for uid/gid); it may be nil.
func resolveSFTPStartDir(rootFS, targetUser string, userInfo *tsm.UserInfo) string {
	const defaultHome = "/home"
	if userInfo != nil && userInfo.Home != "" && userInfo.Home != "/root" {
		if info, err := os.Stat(filepath.Join(rootFS, userInfo.Home)); err == nil && info.IsDir() {
			return userInfo.Home
		}
	}
	return defaultHome
}

// readStampFile reads the snapshot ID from a .stamp file.
// Returns empty string if file doesn't exist.
func readStampFile(path string) string {
	data, err := os.ReadFile(path + ".stamp")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// writeStampFile writes a snapshot ID to a .stamp file atomically.
func writeStampFile(path, snapshotID string) error {
	stampPath := path + ".stamp"
	tmpPath := stampPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(snapshotID+"\n"), 0644); err != nil {
		return err
	}
	return os.Rename(tmpPath, stampPath)
}

// isSubvolume returns true if the path is a btrfs subvolume.
func isSubvolume(path string) bool {
	return btrfsutil.IsSubvolume(path)
}

// isDirEmpty returns true if the directory contains no files (ignoring . and ..).
func isDirEmpty(path string) bool {
	entries, err := os.ReadDir(path)
	if err != nil {
		return true // treat errors as empty
	}
	return len(entries) == 0
}

// controlServer wraps the HTTP server and listener for cleanup.
type controlServer struct {
	handler  http.Handler
	listener net.Listener
	sockPath string
	rootFS   string // the rootFS this control server is associated with
	done     chan struct{}
}

// controlServerCloseTimeout bounds waiting for the Accept loop after closing
// its listener. Close normally wakes Accept immediately, but a stuck Unix
// socket/virtiofs implementation must not hold controlServerManager.mu forever.
const controlServerCloseTimeout = 2 * time.Second

// Close shuts down the control server and removes the socket file.
func (c *controlServer) Close() error {
	closeErr := c.listener.Close()
	select {
	case <-c.done:
	case <-time.After(controlServerCloseTimeout):
		// The listener is closed and the socket path can safely be unlinked even
		// if the serving goroutine is still stuck in Accept. In particular, do
		// not make a new session in this or another frame wait forever for it.
		log.Printf("control server %s did not stop after listener close", c.sockPath)
	}
	removeErr := os.Remove(c.sockPath)
	if closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		return closeErr
	}
	if removeErr != nil && !os.IsNotExist(removeErr) {
		return removeErr
	}
	return nil
}

// startControlServer starts the HTTP control server on a Unix socket.
// The server expects a vsock-style handshake (CONNECT/OK) before HTTP.
//
// To avoid Unix socket path length limits (~108 chars), the socket is bound
// using a relative path from within rootFS. The full sockPath is still stored
// for cleanup.
func startControlServer(sockPath, rootFS string) (*controlServer, error) {
	// Remove existing socket file if it exists
	os.Remove(sockPath)

	// Bind through a directory fd to avoid Unix socket path length limits
	// without changing the process-wide working directory. A relative chdir
	// here races with every other session using relative paths.
	sockName := filepath.Base(sockPath) // e.g., "thunder.sock"
	sockDir := filepath.Dir(sockPath)   // e.g., rootFS/id

	// Ensure the socket directory exists. The /id directory may not have been
	// created yet if no ref has been associated with this frame. Reapply its
	// ownership here so frames created by older versions and fast forks are
	// usable by the default unprivileged user too.
	if err := os.MkdirAll(sockDir, 0755); err != nil {
		return nil, fmt.Errorf("create socket dir %s: %w", sockDir, err)
	}
	configureIDDir(sockDir)

	dir, err := os.Open(sockDir)
	if err != nil {
		return nil, fmt.Errorf("open socket dir %s: %w", sockDir, err)
	}
	fdSockPath := fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), sockName)
	ln, listenErr := net.Listen("unix", fdSockPath)
	dir.Close()
	if listenErr != nil {
		return nil, fmt.Errorf("listen on control socket %s: %w", sockPath, listenErr)
	}

	// Make socket accessible
	if err := os.Chmod(sockPath, 0666); err != nil {
		log.Printf("Warning: failed to chmod control socket: %v", err)
	}

	log.Printf("Control socket listening on %s", sockPath)

	cs := &controlServer{
		listener: ln,
		sockPath: sockPath,
		rootFS:   rootFS,
		done:     make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ping", handlePing)
	mux.HandleFunc("/version", handleVersion)
	mux.HandleFunc("/snap", cs.handleSnap)
	mux.HandleFunc("/fork", makeForkHandler(cs.rootFS))
	mux.HandleFunc("/create", cs.handleCreate)
	mux.HandleFunc("/taint", cs.handleTaint)
	mux.HandleFunc("/delete-snap", handleDeleteSnap)
	mux.HandleFunc("/delete-frame", cs.handleDeleteFrame)
	mux.HandleFunc("/list-snaps", handleListSnaps)
	mux.HandleFunc("/list-frames", cs.handleListFrames)
	mux.HandleFunc("/download-docker", handleDownloadDocker)
	mux.HandleFunc("/download-snap", handleDownloadSnap)
	mux.HandleFunc("/who-has", handleWhoHas)
	mux.HandleFunc("/ts/servers.json", handleServersJSONControl)
	// Ref and frame UUID-based API handlers (per-user, keyed off the frame's
	// rootFS path).
	mux.HandleFunc("/ref/create", cs.handleRefCreate)
	mux.HandleFunc("/ref/move", cs.handleRefMove)
	mux.HandleFunc("/ref/delete", cs.handleRefDelete)
	mux.HandleFunc("/refs", cs.handleListRefs)
	mux.HandleFunc("/reflog", cs.handleReflog)
	mux.HandleFunc("/log", cs.handleLog)
	mux.HandleFunc("/autorun", cs.handleAutorun)
	// Frame resolution and history management for ts frame/go/undo
	mux.HandleFunc("/frame", cs.handleFrame)
	mux.HandleFunc("/resolve-frame", cs.handleResolveFrame)
	mux.HandleFunc("/clone-history", cs.handleCloneHistory)
	mux.HandleFunc("/prune-history", cs.handlePruneHistory)
	cs.handler = mux

	go cs.serve()

	return cs, nil
}

// serve accepts connections and handles the vsock handshake before HTTP.
func (c *controlServer) serve() {
	defer close(c.done)
	for {
		conn, err := c.listener.Accept()
		if err != nil {
			return
		}
		go c.handleConn(conn)
	}
}

// handleConn handles a single connection with vsock handshake then HTTP control or /enter session.
func (c *controlServer) handleConn(conn net.Conn) {
	defer conn.Close()
	// Bound an incomplete handshake without imposing an absolute timeout on
	// the long-lived /enter stream that follows it.
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	// The in-container `ts` client uses the same code path to reach two kinds of
	// control sockets: a real cloud-hypervisor vsock (for VM/VMX frames) and this
	// Unix socket (for plain container frames). Cloud-hypervisor's vsock requires
	// a "CONNECT <port>\n" / "OK <port>\n" text handshake before the real stream,
	// so we emulate that handshake here and dispatch based on port:
	//   - Port 5223: HTTP control protocol (snap, refs, etc.)
	//   - Port 5224: /enter session protocol (ts go/undo from inside containers)
	reader := bufio.NewReader(conn)
	port, err := thunderproto.ParseConnectLine(reader)
	if err != nil {
		thunderproto.WriteError(conn, "invalid handshake")
		log.Printf("control socket: handshake failed: %v", err)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	switch port {
	case thunderproto.Port: // 5223 - HTTP control
		if err := thunderproto.WriteOK(conn, port); err != nil {
			log.Printf("control socket: failed to write OK: %v", err)
			return
		}
		c.serveHTTP(conn, reader)

	case thunderproto.EnterPort: // 5224 - /enter session protocol
		c.handleEnter(conn, reader)

	default:
		thunderproto.WriteError(conn, "invalid port")
		log.Printf("control socket: unknown port %d", port)
	}
}

// serveHTTP handles the HTTP control protocol after the CONNECT handshake.
func (c *controlServer) serveHTTP(conn net.Conn, reader *bufio.Reader) {
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		req, err := http.ReadRequest(reader)
		if err != nil {
			if err != io.EOF {
				log.Printf("control socket: failed to read request: %v", err)
			}
			return
		}

		// Bound HTTP request bodies; endpoints accept small JSON/control
		// payloads, not arbitrary unbounded streams.
		req.Body = http.MaxBytesReader(nil, req.Body, 1<<20)
		_ = conn.SetReadDeadline(time.Time{})

		// Create response writer
		rw := newControlResponseWriter(conn)
		log.Printf("control socket: handling %s %s", req.Method, req.URL.Path)
		c.handler.ServeHTTP(rw, req)
		if err := rw.finish(); err != nil {
			log.Printf("control socket: failed to write response: %v", err)
			return
		}

		// HTTP/1.0 style: close after one request
		return
	}
}

// enterSessionEnv returns THUNDERSNAP_HOST/THUNDERSNAP_FRAME env vars for the
// /enter session protocol, given the control server's rootFS (to derive the
// owning tailscale user) and the frame UUID string sent by the client. It is
// best-effort: any failure to derive the user or parse the UUID yields nil so a
// session is never failed just because its descriptive env could not be built.
func enterSessionEnv(rootFS, uuidStr string) []string {
	if uuidStr == "" {
		return nil
	}
	id, err := frameid.Parse(uuidStr)
	if err != nil {
		return nil
	}
	user, err := namespaceFromRootFS(rootFS)
	if err != nil {
		return nil
	}
	return thundersnapSessionEnv(user, id)
}

// resolveEnterFramePath validates the frame identifier supplied by /enter and
// resolves it under the namespace owning rootFS. It intentionally requires a
// canonical UUID rather than accepting paths, aliases, or relative components.
func resolveEnterFramePath(rootFS, frameID string) (string, error) {
	id, err := frameid.Parse(frameID)
	if err != nil {
		return "", fmt.Errorf("invalid frame ID %q: %w", frameID, err)
	}
	if rootFS == "" {
		return "", errors.New("control server has no root filesystem")
	}
	userFsDir := filepath.Dir(rootFS)
	framePath := filepath.Join(userFsDir, id.String())
	if filepath.Dir(framePath) != userFsDir {
		return "", fmt.Errorf("frame ID %q resolves outside namespace", frameID)
	}
	info, err := os.Stat(framePath)
	if err != nil {
		return "", fmt.Errorf("stat frame %s: %w", framePath, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("frame %s is not a directory", framePath)
	}
	return framePath, nil
}

// handleEnter handles the /enter session protocol on port 5224. It performs the
// full frame setup sequence (same as runContainerSession for SSH) before proxying.
//
// Protocol:
//  1. Server sends OK 5224\n
//  2. Client sends: uuid\0user\0pty\0argc\0arg0\0arg1\0...argN\0
//  3. Server resolves UUID, prepares rootfs, creates control socket
//  4. Server connects to host vshd and sends VMX header
//  5. Connection switches to vshdproto TLV framing
func (c *controlServer) handleEnter(clientConn net.Conn, clientReader *bufio.Reader) {
	// Send OK to indicate we're ready for the enter request
	if err := thunderproto.WriteOK(clientConn, thunderproto.EnterPort); err != nil {
		log.Printf("control socket: enter failed to write OK: %v", err)
		return
	}

	// Parse the enter request header: uuid\0user\0pty\0argc\0args...
	uuid, err := readNullTerminatedField(clientReader)
	if err != nil {
		log.Printf("control socket: enter failed to read uuid: %v", err)
		return
	}

	targetUser, err := readNullTerminatedField(clientReader)
	if err != nil {
		log.Printf("control socket: enter failed to read user: %v", err)
		return
	}

	ptyStr, err := readNullTerminatedField(clientReader)
	if err != nil {
		log.Printf("control socket: enter failed to read pty: %v", err)
		return
	}
	isPty := ptyStr == "1"

	argcStr, err := readNullTerminatedField(clientReader)
	if err != nil {
		log.Printf("control socket: enter failed to read argc: %v", err)
		return
	}
	argc, err := strconv.Atoi(argcStr)
	if err != nil || argc < 0 || argc > maxEnterArgs {
		log.Printf("control socket: enter rejected invalid argc %q", argcStr)
		return
	}

	var cmdArgs []string
	for i := 0; i < argc; i++ {
		arg, err := readNullTerminatedField(clientReader)
		if err != nil {
			log.Printf("control socket: enter failed to read arg %d: %v", i, err)
			return
		}
		cmdArgs = append(cmdArgs, arg)
	}

	log.Printf("control socket: enter uuid=%s user=%s pty=%v argc=%d", uuid, targetUser, isPty, argc)

	// --- Full frame setup (same as runContainerSession for SSH) ---

	// 1. Parse and resolve a canonical frame ID strictly beneath the caller's
	// namespace. The old path accepted absolute paths and traversal strings and
	// prepared the target before establishing any frame ownership.
	framePath, err := resolveEnterFramePath(c.rootFS, uuid)
	if err != nil {
		log.Printf("control socket: enter rejected frame %q: %v", uuid, err)
		return
	}

	// 2. Acquire the target control-server reference before mutating/preparing
	// the frame. This pins its lifecycle against concurrent teardown.
	_, err = controlServers.getOrCreateControlServer(framePath)
	if err != nil {
		log.Printf("control socket: enter failed to create control server: %v", err)
		return
	}
	defer controlServers.releaseControlServer(framePath)

	// 3. Prepare container rootFS (same as SSH path).
	if err := prepareContainerRootFS(framePath, ""); err != nil {
		log.Printf("control socket: enter failed to prepare rootfs: %v", err)
		return
	}

	// 4. Dial host vshd (same as SSH path)
	sockPath, err := hostVshd.ensure()
	if err != nil {
		log.Printf("control socket: enter failed to ensure host vshd: %v", err)
		return
	}
	vshdConn, err := net.Dial("unix", sockPath)
	if err != nil {
		log.Printf("control socket: enter failed to dial host vshd: %v", err)
		return
	}
	defer vshdConn.Close()

	// 5. Write vshd request (same as SSH path)
	// The frame rootfs is an absolute host path; vshd reconstructs it from the
	// VMX header as filepath.Clean("/" + framePath), so strip the leading slash.
	absRootFS, err := filepath.Abs(framePath)
	if err != nil {
		log.Printf("control socket: enter failed to get abs path: %v", err)
		return
	}
	framePathHdr := strings.TrimPrefix(absRootFS, "/")
	writeVshdRequest(vshdConn, framePathHdr, targetUser, isPty, cmdArgs, enterSessionEnv(c.rootFS, uuid))

	// 6. Proxy the session bidirectionally
	// The client speaks vshdproto TLV directly, so we just relay bytes between
	// the client and vshd - no re-framing needed.
	done := make(chan struct{}, 2)

	// Client -> vshd (use clientReader which may have buffered data)
	go func() {
		io.Copy(vshdConn, clientReader)
		vshdConn.(*net.UnixConn).CloseWrite()
		done <- struct{}{}
	}()

	// vshd -> client
	go func() {
		io.Copy(clientConn, vshdConn)
		clientConn.Close()
		done <- struct{}{}
	}()

	// Wait for both directions to complete
	<-done
	<-done

	log.Printf("control socket: enter session ended")
}

// readNullTerminatedField reads a null-terminated string from the reader.
const (
	maxEnterFieldBytes = 64 << 10
	maxEnterArgs       = 4096
)

func readNullTerminatedField(r *bufio.Reader) (string, error) {
	var buf []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if b == 0 {
			return string(buf), nil
		}
		if len(buf) >= maxEnterFieldBytes {
			return "", fmt.Errorf("null-terminated field exceeds %d bytes", maxEnterFieldBytes)
		}
		buf = append(buf, b)
	}
}

// controlResponseWriter implements http.ResponseWriter for control socket connections.
type controlResponseWriter struct {
	conn          net.Conn
	headers       http.Header
	statusCode    int
	body          []byte
	headerWritten bool
	streaming     bool // if true, writes go directly to conn
}

func newControlResponseWriter(conn net.Conn) *controlResponseWriter {
	return &controlResponseWriter{
		conn:    conn,
		headers: make(http.Header),
	}
}

func (w *controlResponseWriter) Header() http.Header {
	return w.headers
}

func (w *controlResponseWriter) Write(data []byte) (int, error) {
	if w.streaming {
		// In streaming mode, write headers on first write, then write directly
		if !w.headerWritten {
			if err := w.writeHeaders(); err != nil {
				return 0, err
			}
		}
		return w.conn.Write(data)
	}
	// Buffered mode: accumulate in body
	w.body = append(w.body, data...)
	return len(data), nil
}

func (w *controlResponseWriter) WriteHeader(statusCode int) {
	w.statusCode = statusCode
}

// Flush implements http.Flusher for streaming responses
func (w *controlResponseWriter) Flush() {
	// Enable streaming mode on first flush
	if !w.streaming {
		w.streaming = true
	}
	// For net.Conn, writes are typically unbuffered, so nothing extra to do
}

// writeHeaders writes the HTTP status and headers to the connection
func (w *controlResponseWriter) writeHeaders() error {
	if w.headerWritten {
		return nil
	}
	w.headerWritten = true

	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}

	// Write status line
	statusText := http.StatusText(w.statusCode)
	if _, err := fmt.Fprintf(w.conn, "HTTP/1.0 %d %s\r\n", w.statusCode, statusText); err != nil {
		return err
	}

	// For streaming, use chunked-style (no content-length)
	// Write headers (skip Content-Length for streaming)
	for key, values := range w.headers {
		if w.streaming && key == "Content-Length" {
			continue
		}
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

	return nil
}

func (w *controlResponseWriter) finish() error {
	if w.streaming {
		// Already wrote everything directly
		return nil
	}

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

	// Write body
	if _, err := w.conn.Write(w.body); err != nil {
		return err
	}

	return nil
}

// ControlRequest represents a request to the control socket.
type ControlRequest struct {
	Command string `json:"command"`
}

// ControlResponse represents a response from the control socket.
type ControlResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	// Version is set by /version (and only meaningful then): the daemon's build
	// version, for the client/server version handshake (ts version).
	Version string `json:"version,omitempty"`
}

// requireMethod enforces the HTTP method for a handler. It writes a 405 and
// returns false when the method does not match, in which case the caller should
// return immediately.
func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// writeJSON writes v as a JSON response with the given status code. A status of
// 0 or http.StatusOK leaves the default 200 in place (no explicit WriteHeader),
// matching the success paths that never called WriteHeader.
func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	if code != 0 && code != http.StatusOK {
		w.WriteHeader(code)
	}
	json.NewEncoder(w).Encode(v)
}

func handlePing(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req ControlRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.Command != "ping" {
		http.Error(w, "unknown command", http.StatusBadRequest)
		return
	}

	writeJSON(w, http.StatusOK, ControlResponse{
		Status:  "ok",
		Message: "pong",
	})
}

// handleVersion handles POST /version - reports the daemon's build version.
// It mirrors /ping (POST a ControlRequest with Command="version") and returns
// the daemon's embedded version string, which `ts version` compares against the
// client's own version.
func handleVersion(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req ControlRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.Command != "version" {
		http.Error(w, "unknown command", http.StatusBadRequest)
		return
	}

	writeJSON(w, http.StatusOK, ControlResponse{
		Status:  "ok",
		Version: version.String(),
	})
}

// SnapResponse is the response from the /snap endpoint
type SnapResponse struct {
	Status     string `json:"status"`
	SnapshotID string `json:"snapshot_id,omitempty"`
	Message    string `json:"message,omitempty"`
}

// SnapStreamEvent is a single event in the streaming snap response (NDJSON format).
// Type is "progress" for intermediate progress or "result" for the final result.
type SnapStreamEvent struct {
	Type       string `json:"type"`                  // "progress" or "result"
	Message    string `json:"message,omitempty"`     // progress message
	Status     string `json:"status,omitempty"`      // "ok" or "error" (for result)
	SnapshotID string `json:"snapshot_id,omitempty"` // snapshot ID (for result)
}

// snapProgressWriter wraps an http.ResponseWriter to write progress events
// progressEmitter is the shared machinery for the NDJSON streaming progress
// writers (/snap, /create, /download-snap, /download-docker). It owns the JSON
// encoder and the optional flusher, and emits each event as a line of NDJSON
// followed by a flush. Each endpoint embeds it and supplies its own typed event
// structs.
type progressEmitter struct {
	flusher http.Flusher
	encoder *json.Encoder
}

func newProgressEmitter(w http.ResponseWriter) progressEmitter {
	pe := progressEmitter{encoder: json.NewEncoder(w)}
	if f, ok := w.(http.Flusher); ok {
		pe.flusher = f
	}
	return pe
}

// emit writes v as one NDJSON line and flushes if possible.
func (pe *progressEmitter) emit(v any) error {
	if err := pe.encoder.Encode(v); err != nil {
		return err
	}
	if pe.flusher != nil {
		pe.flusher.Flush()
	}
	return nil
}

// threeSnapProgress coordinates progress reporting for root/home/work snaps.
// It tracks stats for each component and emits a combined progress line.
type threeSnapProgress struct {
	emitter progressEmitter
	root    tsm.IndexerStats
	home    tsm.IndexerStats
	work    tsm.IndexerStats
}

func newThreeSnapProgress(w http.ResponseWriter) *threeSnapProgress {
	return &threeSnapProgress{emitter: newProgressEmitter(w)}
}

// formatComponent formats a single component's stats as "name %d+%d %.3fG"
func formatComponent(name string, stats tsm.IndexerStats) string {
	return fmt.Sprintf("%s %d+%d %.3fG",
		name,
		stats.UnmodifiedEntries,
		stats.ModifiedEntries,
		float64(stats.TotalBytes)/(1024*1024*1024))
}

// emit sends the current combined progress line
func (p *threeSnapProgress) emit() {
	msg := fmt.Sprintf("%-25.25s %-25.25s %-25.25s",
		formatComponent("root", p.root),
		formatComponent("home", p.home),
		formatComponent("work", p.work))
	p.emitter.emit(SnapStreamEvent{Type: "progress", Message: msg})
}

// RootCallback returns a callback for the root snap indexer
func (p *threeSnapProgress) RootCallback() func(tsm.IndexerStats) {
	return func(stats tsm.IndexerStats) {
		p.root = stats
		p.emit()
	}
}

// HomeCallback returns a callback for the home snap indexer
func (p *threeSnapProgress) HomeCallback() func(tsm.IndexerStats) {
	return func(stats tsm.IndexerStats) {
		p.home = stats
		p.emit()
	}
}

// WorkCallback returns a callback for the work snap indexer
func (p *threeSnapProgress) WorkCallback() func(tsm.IndexerStats) {
	return func(stats tsm.IndexerStats) {
		p.work = stats
		p.emit()
	}
}

// Final emits the final progress line (after all snaps complete)
func (p *threeSnapProgress) Final() {
	p.emit()
}

// makeSnapHandler creates a /snap handler for the given rootFS.
// This is used by both container (controlServer) and VM handlers.
//
// By default the snap is captured synchronously (instant btrfs snapshot) and
// indexed in the background: the response returns at once with no snap ID.
// With wait=1 the handler blocks until indexing completes and returns the
// content-addressable ID (streaming progress if stream=1). See snapqueue.go
// and background-indexing.md.
func makeSnapHandler(rootFS string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}

		stream := r.URL.Query().Get("stream") == "1"
		subdir := r.URL.Query().Get("subdir")
		wait := r.URL.Query().Get("wait") == "1"

		if stream {
			handleSnapStreaming(w, rootFS, subdir, wait)
			return
		}
		if wait {
			handleSnapWait(w, rootFS, subdir)
			return
		}

		// Default: capture now, index in the background, return immediately.
		if _, err := captureSnapJob(rootFS, subdir, nil); err != nil {
			log.Printf("snap capture failed for %s: %v", rootFS, err)
			writeJSON(w, http.StatusInternalServerError, SnapResponse{
				Status:  "error",
				Message: err.Error(),
			})
			return
		}
		writeJSON(w, http.StatusOK, SnapResponse{
			Status:  "ok",
			Message: "indexing in background",
		})
	}
}

// handleSnapWait is the non-streaming synchronous path: capture, wait for
// background indexing to finish, and return the snap ID as a single JSON
// response. Used by plain HTTP clients that pass wait=1 without stream=1.
func handleSnapWait(w http.ResponseWriter, rootFS, subdir string) {
	job, err := captureSnapJob(rootFS, subdir, nil)
	if err != nil {
		log.Printf("snap failed for %s: %v", rootFS, err)
		writeJSON(w, http.StatusInternalServerError, SnapResponse{
			Status:  "error",
			Message: err.Error(),
		})
		return
	}
	<-job.done
	if job.err != nil {
		writeJSON(w, http.StatusInternalServerError, SnapResponse{
			Status:  "error",
			Message: job.err.Error(),
		})
		return
	}
	log.Printf("Created snapshot %s from %s", job.resultID(), rootFS)
	writeJSON(w, http.StatusOK, SnapResponse{
		Status:     "ok",
		SnapshotID: job.resultID(),
	})
}

// ForkRequest is the request body for /fork.
type ForkRequest struct {
	RefName string `json:"ref_name,omitempty"`
}

// ForkResponse is the response from /fork.
type ForkResponse struct {
	Status  string `json:"status"`
	UUID    string `json:"uuid,omitempty"` // the new frame's UUID
	Message string `json:"message,omitempty"`
}

// handleFork handles POST /fork - capture the current frame as a background
// snap and create a new frame cloned from the current frame's live
// filesystem. This is the fast path for `ts go ::` / `ts frame ::`: it avoids
// blocking on content-addressable indexing (the current frame's snap is
// recorded in the background) and avoids needing the snap ID to build the new
// frame (the new frame is cloned directly from the live subvolumes).
// makeForkHandler returns a /fork handler for the given rootFS, used by both
// the container control server and the VM control handler. It captures the
// current frame as a background snap and creates a new frame cloned from the
// current frame's live filesystem. This is the fast path for `ts go ::` /
// `ts frame ::`: it avoids blocking on content-addressable indexing (the
// current frame's snap is recorded in the background) and avoids needing the
// snap ID to build the new frame (the new frame is cloned directly from the
// live subvolumes).
func makeForkHandler(rootFS string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		var req ForkRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "invalid request body", http.StatusBadRequest)
			return
		}
		if req.RefName != "" {
			if err := refs.ValidateName(req.RefName); err != nil {
				jsonError(w, fmt.Sprintf("invalid ref name: %v", err), http.StatusBadRequest)
				return
			}
			user, err := namespaceFromRootFS(rootFS)
			if err != nil {
				jsonError(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if namespaceRefStore(user).Exists(req.RefName) {
				jsonError(w, fmt.Sprintf("ref %q already exists", req.RefName), http.StatusConflict)
				return
			}
		}
		uuid, err := forkFrame(rootFS)
		if err != nil {
			log.Printf("fork failed for %s: %v", rootFS, err)
			writeJSON(w, http.StatusInternalServerError, ForkResponse{
				Status:  "error",
				Message: err.Error(),
			})
			return
		}
		if req.RefName != "" {
			user, err := namespaceFromRootFS(rootFS)
			if err != nil {
				jsonError(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if err := namespaceRefStore(user).Create(req.RefName, uuid); err != nil {
				log.Printf("failed to create ref %s for forked frame %s: %v", req.RefName, uuid, err)
				jsonError(w, fmt.Sprintf("create ref: %v", err), http.StatusInternalServerError)
				return
			}
		}
		writeJSON(w, http.StatusOK, ForkResponse{
			Status: "ok",
			UUID:   uuid.String(),
		})
	}
}

// handleSnapStreaming handles the streaming version of /snap. With wait=1 it
// streams indexing progress and the final result event (the worker, which
// owns the progress emitter, writes both); without wait it returns an
// immediate ack and indexing continues in the background.
func handleSnapStreaming(w http.ResponseWriter, rootFS, subdir string, wait bool) {
	w.Header().Set("Content-Type", "application/x-ndjson")

	// Enable streaming mode immediately by flushing.
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	encoder := json.NewEncoder(w)

	var progress *threeSnapProgress
	if wait {
		progress = newThreeSnapProgress(w)
	}

	job, err := captureSnapJob(rootFS, subdir, progress)
	if err != nil {
		log.Printf("snap failed for %s: %v", rootFS, err)
		encoder.Encode(SnapStreamEvent{
			Type:    "result",
			Status:  "error",
			Message: err.Error(),
		})
		return
	}

	if !wait {
		// Indexing happens in the background; ack immediately with no ID.
		encoder.Encode(SnapStreamEvent{
			Type:    "result",
			Status:  "ok",
			Message: "indexing in background",
		})
		return
	}

	// The worker emits progress events and the final result event via the
	// progress emitter; just wait for it to finish.
	<-job.done
}

// handleSnap handles POST /snap - create a snapshot of the container's rootFS
func (c *controlServer) handleSnap(w http.ResponseWriter, r *http.Request) {
	makeSnapHandler(c.rootFS)(w, r)
}

// TaintRequest is the request body for /taint
type TaintRequest struct {
	TaintName string `json:"taint_name"`
}

// TaintResponse is the response from /taint
type TaintResponse struct {
	Status  string   `json:"status"`
	Message string   `json:"message,omitempty"`
	Taints  []string `json:"taints,omitempty"`
}

// handleTaint handles /taint. GET lists the current frame's taints; POST
// adds a taint (taint_name in the body). The POST read-modify-write of the
// frame sidecar is serialized against the snap-indexing worker via the
// per-frame sidecar lock (updateFrameMetaLocked) so a concurrent
// background-snap finalize can't clobber the taint, and vice versa.
func (c *controlServer) handleTaint(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		frameMeta, _ := readFrameSidecar(c.rootFS)
		var taints []string
		if frameMeta != nil {
			taints = frameMeta.Taints
		}
		writeJSON(w, http.StatusOK, TaintResponse{Status: "ok", Taints: taints})
		return
	}
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req TaintRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.TaintName == "" {
		writeJSON(w, http.StatusBadRequest, TaintResponse{
			Status:  "error",
			Message: "taint_name is required",
		})
		return
	}

	// Read-modify-write the frame sidecar under the per-frame sidecar lock
	// (shared with the snap-indexing worker) so a concurrent background-snap
	// finalize can't clobber this taint, and vice versa.
	frameMeta, err := globalSnapQueue.updateFrameMetaLocked(c.rootFS, func(m *frames.Frame) {
		if m.Rootfs == "" {
			// Create default frame metadata if none exists.
			m.Rootfs = readStampFile(c.rootFS)
		}
		found := false
		for _, t := range m.Taints {
			if t == req.TaintName {
				found = true
				break
			}
		}
		if !found {
			m.Taints = append(m.Taints, req.TaintName)
			m.Taints = UnionTaints(m.Taints)
		}
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, TaintResponse{
			Status:  "error",
			Message: fmt.Sprintf("write frame meta: %v", err),
		})
		return
	}

	log.Printf("Added taint %q to %s, taints now: %v", req.TaintName, c.rootFS, frameMeta.Taints)

	writeJSON(w, http.StatusOK, TaintResponse{
		Status: "ok",
		Taints: frameMeta.Taints,
	})
}

// DeleteSnapRequest is the request body for /delete-snap
type DeleteSnapRequest struct {
	SnapshotID string `json:"snapshot_id"`
}

// DeleteSnapResponse is the response from /delete-snap
type DeleteSnapResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// handleDeleteSnap handles POST /delete-snap - delete a snapshot
// When deleting a snap that has children, updates the children to point
// to the deleted snap's parent, maintaining the parent chain integrity.
func handleDeleteSnap(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req DeleteSnapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.SnapshotID == "" {
		writeJSON(w, http.StatusBadRequest, DeleteSnapResponse{
			Status:  "error",
			Message: "snapshot_id is required",
		})
		return
	}

	// Check that the snapshot exists
	snapPath := filepath.Join(*flagSnapsDir, req.SnapshotID)
	if _, err := os.Stat(snapPath); os.IsNotExist(err) {
		writeJSON(w, http.StatusNotFound, DeleteSnapResponse{
			Status:  "error",
			Message: fmt.Sprintf("snapshot %q not found", req.SnapshotID),
		})
		return
	}

	// Read the snap's metadata to get its parent
	snapMeta, _ := readSnapMeta(*flagSnapsDir, req.SnapshotID)
	var deletedParent string
	if snapMeta != nil {
		deletedParent = snapMeta.Parent
	}

	// Find all snaps that have this snap as their parent and update them
	if err := relinkSnapChildren(*flagSnapsDir, req.SnapshotID, deletedParent); err != nil {
		log.Printf("Warning: failed to relink children of %s: %v", req.SnapshotID, err)
	}

	// Delete the snapshot directory (btrfs subvolume)
	if err := btrfsDeleteSubvol(snapPath); err != nil {
		writeJSON(w, http.StatusInternalServerError, DeleteSnapResponse{
			Status:  "error",
			Message: err.Error(),
		})
		return
	}

	// Delete associated files
	os.Remove(snapPath + ".jsonc") // metadata
	os.Remove(snapPath + ".stamp") // stamp file
	os.Remove(snapPath + ".tsm")   // tsm manifest
	os.Remove(snapPath + ".tsc")   // tsc manifest

	log.Printf("Deleted snapshot %s", req.SnapshotID)

	writeJSON(w, http.StatusOK, DeleteSnapResponse{
		Status: "ok",
	})
}

// relinkSnapChildren finds all snaps that have oldParent as their parent
// and updates them to point to newParent instead.
func relinkSnapChildren(snapsDir, oldParent, newParent string) error {
	entries, err := os.ReadDir(snapsDir)
	if err != nil {
		return fmt.Errorf("read snapshots dir: %w", err)
	}

	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".jsonc") {
			continue
		}

		snapID := strings.TrimSuffix(entry.Name(), ".jsonc")
		if snapID == oldParent {
			continue // Skip the snap being deleted
		}

		meta, err := readSnapMeta(snapsDir, snapID)
		if err != nil || meta == nil {
			continue
		}

		if meta.Parent == oldParent {
			meta.Parent = newParent
			if err := writeSnapMeta(snapsDir, snapID, meta); err != nil {
				log.Printf("Warning: failed to update parent for snap %s: %v", snapID, err)
			} else {
				log.Printf("Relinked snap %s: parent changed from %s to %s", snapID, oldParent, newParent)
			}
		}
	}

	return nil
}

// DeleteFrameRequest is the request body for /delete-frame. The CLI's
// `ts frame --delete <uuid>` sends UUID; older/ref-based callers send
// FrameName (a ref). Either is accepted: UUID addresses the frame directly,
// FrameName is resolved through the user's ref store.
type DeleteFrameRequest struct {
	FrameName string `json:"frame_name"`
	UUID      string `json:"uuid"`
}

// DeleteFrameResponse is the response from /delete-frame
type DeleteFrameResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// handleDeleteFrame handles POST /delete-frame - delete a frame
func (c *controlServer) handleDeleteFrame(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req DeleteFrameRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.UUID == "" && req.FrameName == "" {
		writeJSON(w, http.StatusBadRequest, DeleteFrameResponse{
			Status:  "error",
			Message: "frame_name or uuid is required",
		})
		return
	}

	// Extract tailscale user from rootFS path: fs/<tailscale-user>/<uuid>
	user, err := namespaceFromRootFS(c.rootFS)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, DeleteFrameResponse{
			Status:  "error",
			Message: err.Error(),
		})
		return
	}

	refStore := namespaceRefStore(user)
	frameStore := namespaceFrameStore(user)

	// Resolve the target frame to a UUID. `ts frame --delete <uuid>` addresses
	// the frame directly; a FrameName is a ref resolved through the user's ref
	// store. refNames tracks every ref pointing at the frame so the handler can
	// REFUSE the delete while any remain (a frame with refs is in use; the
	// caller must delete the refs first). A frame may have several refs
	// (aliases); collecting all of them is what lets the gate catch the
	// "deleted by one ref but used by another" disaster.
	var frameID frameid.ID
	var refNames []string
	if req.UUID != "" {
		id, err := frameid.Parse(req.UUID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, DeleteFrameResponse{
				Status:  "error",
				Message: fmt.Sprintf("invalid uuid %q: %v", req.UUID, err),
			})
			return
		}
		frameID = id
		// Find every ref pointing at this UUID so the gate below can refuse if
		// any remain.
		if names, err := refStore.List(); err == nil {
			for _, n := range names {
				if r, gerr := refStore.Get(n); gerr == nil && r.UUID == frameID {
					refNames = append(refNames, n)
				}
			}
		} else {
			log.Printf("Warning: listing refs for frame %s: %v", frameID, err)
		}
	} else {
		ref, err := refStore.Get(req.FrameName)
		if err != nil {
			if err == refs.ErrRefNotFound {
				writeJSON(w, http.StatusNotFound, DeleteFrameResponse{
					Status:  "error",
					Message: fmt.Sprintf("no such frame %q", req.FrameName),
				})
				return
			}
			writeJSON(w, http.StatusInternalServerError, DeleteFrameResponse{
				Status:  "error",
				Message: err.Error(),
			})
			return
		}
		frameID = ref.UUID
		refNames = []string{req.FrameName}
	}
	framePath := framePathForNamespaceUUID(user, frameID)

	// Serialize deletion with new target-frame sessions. The reservation is
	// visible in the manager before checking active refs, so no enter/session
	// can acquire the frame between the ownership check and btrfs removal.
	deleteReserved, activeSessions := controlServers.beginDeleteFrame(framePath)
	if !deleteReserved {
		writeJSON(w, http.StatusConflict, DeleteFrameResponse{
			Status: "error", Message: "frame is already stopping or being deleted",
		})
		return
	}
	deleteCommitted := false
	defer func() {
		if !deleteCommitted {
			controlServers.endDeleteFrame(framePath)
		}
	}()
	if activeSessions != 0 {
		writeJSON(w, http.StatusConflict, DeleteFrameResponse{
			Status:  "error",
			Message: fmt.Sprintf("frame %s has %d active session(s); close them before deleting", frameID, activeSessions),
		})
		return
	}

	// Prevent deleting the current frame.
	if framePath == c.rootFS {
		writeJSON(w, http.StatusBadRequest, DeleteFrameResponse{
			Status:  "error",
			Message: "cannot delete the currently active frame",
		})
		return
	}

	// Refuse to delete a frame that still has refs pointing at it. A frame may
	// have several refs (aliases); deleting the frame while any remain would
	// leave those refs dangling — and worse, a user who deletes by one ref
	// would silently kill a frame that other critical refs depend on. Require
	// the caller to delete every ref first (ts ref delete <name>); only when
	// zero refs remain is the frame safe to remove. This also makes
	// `ts frame --delete <refname>` always refuse (the ref it is addressed by
	// still exists), steering users to delete the ref explicitly.
	if len(refNames) > 0 {
		writeJSON(w, http.StatusConflict, DeleteFrameResponse{
			Status: "error",
			Message: fmt.Sprintf(
				"frame %s still has %d ref(s): %s; delete them first with 'ts ref delete <name>' before deleting the frame",
				frameID, len(refNames), strings.Join(refNames, ", ")),
		})
		return
	}

	// Delete nested subvolumes before the frame. Do not delete the parent if a
	// child failed: preserve the partial tree and surface the exact failures so
	// a retry can succeed rather than leaving an unexplained stale directory.
	var nestedDeleteErrs []error
	for _, path := range []string{
		filepath.Join(framePath, "home"),
		filepath.Join(framePath, "work"),
		filepath.Join(framePath, "id"),
	} {
		if isSubvolume(path) {
			if err := btrfsDeleteSubvol(path); err != nil {
				nestedDeleteErrs = append(nestedDeleteErrs, fmt.Errorf("delete nested subvolume %s: %w", path, err))
			}
		}
	}
	if err := errors.Join(nestedDeleteErrs...); err != nil {
		writeJSON(w, http.StatusInternalServerError, DeleteFrameResponse{Status: "error", Message: err.Error()})
		return
	}

	// Delete the frame directory (btrfs subvolume)
	if err := btrfsDeleteSubvol(framePath); err != nil {
		writeJSON(w, http.StatusInternalServerError, DeleteFrameResponse{
			Status:  "error",
			Message: err.Error(),
		})
		return
	}

	// Delete the frame metadata sidecar. No ref cleanup is needed here: the
	// ref-attached check above guarantees zero refs point at this frame, so
	// there is nothing to dangle. (refNames is empty by construction here; the
	// loop is kept only as a defensive no-op in case a future caller bypasses
	// the gate.)
	if err := frameStore.Delete(frameID); err != nil && err != frames.ErrFrameNotFound {
		log.Printf("Warning: delete frame metadata for %s: %v", frameID, err)
	}
	for _, name := range refNames {
		if err := refStore.Delete(name); err != nil && err != refs.ErrRefNotFound {
			log.Printf("Warning: delete ref %s: %v", name, err)
		}
	}

	controlServers.releaseDeleteFrame(framePath)
	deleteCommitted = true
	log.Printf("Deleted frame %s (refs %v, user %s)", framePath, refNames, user)

	writeJSON(w, http.StatusOK, DeleteFrameResponse{
		Status: "ok",
	})
}

// ListSnapsResponse is the response from /list-snaps
type ListSnapsResponse struct {
	Status string     `json:"status"`
	Snaps  []SnapInfo `json:"snaps,omitempty"`
	Error  string     `json:"error,omitempty"`
}

// SnapInfo contains info about a single snapshot
type SnapInfo struct {
	ID   string `json:"id"`
	Size uint64 `json:"size"` // Total size in bytes from TSM header
}

// handleListSnaps handles GET /list-snaps - list all snapshots with sizes
func handleListSnaps(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}

	entries, err := os.ReadDir(*flagSnapsDir)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, ListSnapsResponse{
			Status: "error",
			Error:  fmt.Sprintf("read snapshots dir: %v", err),
		})
		return
	}

	var snaps []SnapInfo
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".tsm") {
			continue
		}

		snapID := strings.TrimSuffix(entry.Name(), ".tsm")
		// Skip in-progress background-indexing snaps (<jobid>.tmp.tsm); they
		// are renamed to final content-addressed names once indexing completes,
		// and would otherwise appear in `ts snaps` as a bogus <jobid>.tmp entry
		// that vanishes moments later (or persists after a crash mid-index).
		// Matches the same filter in tsm.OpenChunkIndex.
		if strings.HasSuffix(snapID, ".tmp") {
			continue
		}

		// Read TSM to get size from header
		tsmPath := filepath.Join(*flagSnapsDir, entry.Name())
		tsmReader, err := tsm.ReadTSM(tsmPath)
		if err != nil {
			// If we can't read the TSM, skip this snap
			log.Printf("Warning: failed to read TSM for %s: %v", snapID, err)
			continue
		}

		snaps = append(snaps, SnapInfo{
			ID:   snapID,
			Size: tsmReader.Header.TotalSize,
		})
	}

	writeJSON(w, http.StatusOK, ListSnapsResponse{
		Status: "ok",
		Snaps:  snaps,
	})
}

// ListFramesResponse is the response from /list-frames
type ListFramesResponse struct {
	Status string      `json:"status"`
	Frames []FrameInfo `json:"frames,omitempty"`
	Error  string      `json:"error,omitempty"`
}

// FrameInfo contains info about a single frame.
type FrameInfo struct {
	UUID   string   `json:"uuid"`
	Status string   `json:"status"` // "stopped" or number of sessions
	Refs   []string `json:"refs,omitempty"`
}

// handleListFrames handles GET /list-frames - list the requesting user's
// frames with status and all refs pointing to each frame. Frames are stored at
// fs/<user>/<uuid> with a fs/<user>/<uuid>.jsonc sidecar. Legacy non-UUID dirs
// are ignored by the per-user frames.Store.List().
func (c *controlServer) handleListFrames(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}

	user, err := namespaceFromRootFS(c.rootFS)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, ListFramesResponse{
			Status: "error",
			Error:  err.Error(),
		})
		return
	}

	frameStore := namespaceFrameStore(user)
	refStore := namespaceRefStore(user)

	uuids, err := frameStore.List()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, ListFramesResponse{
			Status: "error",
			Error:  fmt.Sprintf("list frames: %v", err),
		})
		return
	}

	// Build a UUID -> refs map. Store.List returns names alphabetically, but
	// sort each group explicitly so this response keeps that contract even if
	// the store implementation changes.
	refsByUUID := map[frameid.ID][]string{}
	if names, err := refStore.List(); err == nil {
		for _, name := range names {
			if ref, err := refStore.Get(name); err == nil {
				refsByUUID[ref.UUID] = append(refsByUUID[ref.UUID], name)
			}
		}
	}
	for uuid := range refsByUUID {
		sort.Strings(refsByUUID[uuid])
	}

	var frameInfos []FrameInfo
	for _, uuid := range uuids {
		// Determine status based on active control servers.
		sessionCount := getActiveFrameCount(framePathForNamespaceUUID(user, uuid))
		status := "stopped"
		if sessionCount > 0 {
			status = fmt.Sprintf("%d", sessionCount)
		}

		frameInfos = append(frameInfos, FrameInfo{
			UUID:   uuid.String(),
			Status: status,
			Refs:   refsByUUID[uuid],
		})
	}

	writeJSON(w, http.StatusOK, ListFramesResponse{
		Status: "ok",
		Frames: frameInfos,
	})
}

// CreateRequest is the request body for /create
type CreateRequest struct {
	// New UUID-based API fields
	SnapshotSpec string `json:"snapshot_spec,omitempty"` // <rootfs>:<home>:<work> format
	RefName      string `json:"ref_name,omitempty"`      // Optional ref to create pointing at new frame

	// Legacy API fields (for backward compatibility)
	FrameName  string `json:"frame_name,omitempty"`
	SnapshotID string `json:"snapshot_id,omitempty"` // Can be single ID or frame spec "rootfs:home:work"

	// Frame-specific fields (alternative to parsing snapshot_id/snapshot_spec)
	RootfsSnap string `json:"rootfs,omitempty"`    // Rootfs snap ID
	HomeSnap   string `json:"home,omitempty"`      // Home snap ID (empty = new empty subvolume)
	WorkSnap   string `json:"work,omitempty"`      // Work snap ID (empty = new empty subvolume)
	Isolation  string `json:"isolation,omitempty"` // "vm", "container", "none"

	// Optional live frame component sources. When set, the corresponding
	// component is cloned directly from that frame instead of from a snap.
	RootfsFrame string `json:"rootfs_frame,omitempty"`
	HomeFrame   string `json:"home_frame,omitempty"`
	WorkFrame   string `json:"work_frame,omitempty"`
}

// parseFrameSpec parses a frame spec string "rootfs:home:work" into components.
// Returns rootfs, home, work snap IDs.
// The string "nil" is treated as empty (allows explicit empty components in frame specs).
func parseFrameSpec(spec string) (rootfs, home, work string) {
	parts := strings.Split(spec, ":")
	if len(parts) >= 1 {
		rootfs = parts[0]
		if rootfs == "nil" {
			rootfs = ""
		}
	}
	if len(parts) >= 2 {
		home = parts[1]
		if home == "nil" {
			home = ""
		}
	}
	if len(parts) >= 3 {
		work = parts[2]
		if work == "nil" {
			work = ""
		}
	}
	return
}

// isFrameSpec returns true if the spec contains ":" indicating a frame spec.
func isFrameSpec(spec string) bool {
	return strings.Contains(spec, ":")
}

// hasBlankRootfs checks if the frame spec has an empty or "nil" rootfs component.
// This is used to detect when a blank container is being requested.
// Returns (isBlank, isExplicitNil) where isExplicitNil means the user wrote "nil".
func hasBlankRootfs(spec string) (isBlank, isExplicitNil bool) {
	if !isFrameSpec(spec) {
		return false, false
	}
	parts := strings.Split(spec, ":")
	if len(parts) == 0 {
		return false, false
	}
	rootfs := parts[0]
	if rootfs == "nil" {
		return true, true
	}
	if rootfs == "" {
		return true, false
	}
	return false, false
}

// CreateResponse is the response from /create
type CreateResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	UUID    string `json:"uuid,omitempty"` // The new frame's UUID
	Path    string `json:"path,omitempty"`
}

// handleCreate handles POST /create - create a new frame from a snapshot
func (c *controlServer) handleCreate(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req CreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	// Check if streaming is requested (needed early for error responses)
	stream := r.URL.Query().Get("stream") == "1"
	isTTY := r.URL.Query().Get("tty") == "1"

	// Allow either snapshot_spec or the legacy rootfs/snapshot_id fields to
	// specify the rootfs; everything funnels through the UUID-based create.
	if req.SnapshotSpec == "" {
		if req.RootfsSnap != "" && req.SnapshotID == "" {
			req.SnapshotID = req.RootfsSnap
		}
		req.SnapshotSpec = req.SnapshotID
	}

	if req.SnapshotSpec == "" {
		writeJSON(w, http.StatusBadRequest, CreateResponse{
			Status:  "error",
			Message: "snapshot_spec (or rootfs) is required",
		})
		return
	}

	c.handleCreateWithUUID(w, req, stream, isTTY)
}

// handleCreateWithUUID handles frame creation using the UUID-based API.
// Frames are created at fs/<user>/<uuid>/ and optionally a ref is bound.
func (c *controlServer) handleCreateWithUUID(w http.ResponseWriter, req CreateRequest, stream, isTTY bool) {
	user, err := namespaceFromRootFS(c.rootFS)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, CreateResponse{
			Status:  "error",
			Message: err.Error(),
		})
		return
	}

	// Parse the snapshot spec
	rootfsSpec, homeSpec, workSpec := parseFrameSpec(req.SnapshotSpec)

	// Reject snap-id components that would escape the snaps directory via
	// filepath.Join (e.g. "..", "/", or an absolute path). Without this a spec
	// like "../fs/<user>/<uuid>::" resolves to another tenant's frame subvolume
	// and would build a frame from their data. (ensureFrameFS re-checks this as
	// a defense-in-depth chokepoint, but validating here returns a clean 400
	// before the frame sidecar is written.)
	for _, id := range []string{rootfsSpec, homeSpec, workSpec} {
		if !validSnapID(id) {
			writeJSON(w, http.StatusBadRequest, CreateResponse{
				Status:  "error",
				Message: fmt.Sprintf("invalid snap id %q: must be a single path component with no '/' or '..'", id),
			})
			return
		}
	}

	// Check if this is a blank container request
	isBlank, isExplicitNil := hasBlankRootfs(req.SnapshotSpec)
	if isBlank && !isExplicitNil {
		writeJSON(w, http.StatusBadRequest, CreateResponse{
			Status:  "error",
			Message: "rootfs component is required (use 'nil' for blank container)",
		})
		return
	}

	// For non-blank containers, verify the rootfs snapshot exists
	if !isBlank {
		snapshotPath := filepath.Join(*flagSnapsDir, rootfsSpec)
		if _, err := os.Stat(snapshotPath); err != nil {
			writeJSON(w, http.StatusNotFound, CreateResponse{
				Status:  "error",
				Message: fmt.Sprintf("rootfs snapshot %q not found", rootfsSpec),
			})
			return
		}
	}

	frameStore := namespaceFrameStore(user)
	refStore := namespaceRefStore(user)

	// If a ref name is provided, validate it and check it doesn't already exist
	if req.RefName != "" {
		if refStore.Exists(req.RefName) {
			writeJSON(w, http.StatusConflict, CreateResponse{
				Status:  "error",
				Message: fmt.Sprintf("ref %q already exists", req.RefName),
			})
			return
		}
	}

	// Generate a new UUID for this frame
	uuid, err := frameid.New()
	if err != nil {
		log.Printf("failed to generate UUID: %v", err)
		writeJSON(w, http.StatusInternalServerError, CreateResponse{
			Status:  "error",
			Message: "failed to generate frame UUID",
		})
		return
	}

	// Build the per-user frame path using UUID.
	framePath := framePathForNamespaceUUID(user, uuid)

	frameMeta := &frames.Frame{
		Rootfs:    rootfsSpec,
		Home:      homeSpec,
		Work:      workSpec,
		Isolation: req.Isolation,
	}
	sourceFrames, err := parseSourceFrames(user, req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, CreateResponse{Status: "error", Message: err.Error()})
		return
	}

	// Persist the metadata sidecar through the per-user store FIRST: it writes
	// fs/<user>/<uuid>.jsonc (stamping CreatedAt), which buildFrameFS then reads
	// to assemble the rootfs/home/work subvolumes. (Doing the FS build first
	// would write the sidecar twice and collide with store.Create.)
	if err := frameStore.Create(uuid, frameMeta); err != nil {
		log.Printf("failed to store frame metadata: %v", err)
		writeJSON(w, http.StatusInternalServerError, CreateResponse{
			Status:  "error",
			Message: err.Error(),
		})
		return
	}

	// For streaming mode, delegate to the streaming handler.
	if stream {
		handleCreateStreamingWithUUID(w, req, framePath, frameMeta, uuid, refStore, isTTY)
		return
	}

	// Assemble the frame's filesystem from the (already-written) sidecar.
	if err := buildFrameFS(framePath, frameMeta, sourceFrames); err != nil {
		log.Printf("create frame failed: %v", err)
		writeJSON(w, http.StatusInternalServerError, CreateResponse{
			Status:  "error",
			Message: err.Error(),
		})
		return
	}

	// Create the ref if requested
	if req.RefName != "" {
		if err := refStore.Create(req.RefName, uuid); err != nil {
			log.Printf("failed to create ref %s: %v", req.RefName, err)
			// Frame was created but ref failed - log warning
		} else {
			log.Printf("Created ref %s -> %s for user %s", req.RefName, uuid, user)
		}
	}

	log.Printf("Created frame %s (UUID: %s) from snapshot spec %s", framePath, uuid, req.SnapshotSpec)

	writeJSON(w, http.StatusOK, CreateResponse{
		Status: "ok",
		UUID:   uuid.String(),
		Path:   framePath,
	})
}

func parseSourceFrames(user string, req CreateRequest) ([3]string, error) {
	var out [3]string
	for i, value := range []string{req.RootfsFrame, req.HomeFrame, req.WorkFrame} {
		if value == "" {
			continue
		}
		id, err := frameid.Parse(value)
		if err != nil || !namespaceFrameStore(user).Exists(id) {
			return out, fmt.Errorf("source frame %q not found", value)
		}
		out[i] = framePathForNamespaceUUID(user, id)
	}
	return out, nil
}

// cloneLiveFrameComponents captures each named source frame like `ts snap -q`,
// then builds the new frame from the captured temporary subvolumes. This both
// records/indexes each source in the background and gives creation a stable
// point-in-time view without waiting for content-addressable IDs.
func cloneLiveFrameComponents(dst string, meta *frames.Frame, sources [3]string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}

	q := globalSnapQueue
	q.mu.Lock()
	locked := true
	defer func() {
		if locked {
			q.mu.Unlock()
		}
	}()

	jobs := make(map[string]*snapJob)
	for _, source := range sources {
		if source == "" || jobs[source] != nil {
			continue
		}
		job, err := q.captureSnapJobLocked(source, "", nil)
		if err != nil {
			return fmt.Errorf("capture source frame %s: %w", filepath.Base(source), err)
		}
		jobs[source] = job
	}

	rootSource := sources[0]
	if rootSource != "" {
		rootTmp := jobs[rootSource].componentTmp(compRoot)
		if rootTmp == "" {
			return fmt.Errorf("source frame %s has no root component", filepath.Base(rootSource))
		}
		if err := btrfsSnapshot(rootTmp, dst, false); err != nil {
			return err
		}
	} else if meta.Rootfs != "" {
		if err := btrfsSnapshot(filepath.Join(*flagSnapsDir, meta.Rootfs), dst, false); err != nil {
			return err
		}
	} else {
		if err := btrfsCreateSubvol(dst); err != nil {
			return err
		}
		if err := setupMinimalRootfs(dst); err != nil {
			return err
		}
	}
	removeComponent := func(path string) error {
		if isSubvolume(path) {
			return btrfsDeleteSubvol(path)
		}
		return os.RemoveAll(path)
	}
	for i, name := range []string{"home", "work"} {
		target := filepath.Join(dst, name)
		if err := removeComponent(target); err != nil {
			return err
		}
		source := sources[i+1]
		snap := []string{meta.Home, meta.Work}[i]
		if source != "" {
			kind := []componentKind{compHome, compWork}[i]
			tmp := jobs[source].componentTmp(kind)
			if tmp == "" {
				if err := btrfsCreateSubvol(target); err != nil {
					return err
				}
			} else if err := btrfsSnapshot(tmp, target, false); err != nil {
				return err
			}
		} else if snap != "" {
			if err := btrfsSnapshot(filepath.Join(*flagSnapsDir, snap), target, false); err != nil {
				return err
			}
		} else if err := btrfsCreateSubvol(target); err != nil {
			return err
		} else if err := os.Chown(target, tsm.ThundersnapUID, tsm.ThundersnapGID); err != nil {
			return err
		}
	}
	q.mu.Unlock()
	locked = false

	if err := writeFrameSidecar(dst, meta); err != nil {
		return err
	}
	finalizeFrameRootfs(dst)
	idPath := filepath.Join(dst, "id")
	if err := removeComponent(idPath); err != nil {
		return err
	}
	return btrfsCreateSubvol(idPath)
}

// handleCreateStreamingWithUUID handles streaming create for UUID-based frames.
// The metadata sidecar has already been written by the caller via the per-user
// frames.Store; this only assembles the filesystem and binds the optional ref.
func handleCreateStreamingWithUUID(w http.ResponseWriter, req CreateRequest, framePath string, frameMeta *frames.Frame, uuid frameid.ID, refStore *refs.Store, isTTY bool) {
	w.Header().Set("Content-Type", "application/x-ndjson")

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	pw := &createProgressWriter{newProgressEmitter(w)}

	// Check if this is a blank container
	isBlank, _ := hasBlankRootfs(req.SnapshotSpec)

	// For non-blank snap-based roots, check/download the rootfs snap. A live
	// frame source is cloned directly and does not require that metadata snap.
	if !isBlank && req.RootfsFrame == "" {
		snapshotPath := filepath.Join(*flagSnapsDir, frameMeta.Rootfs)
		if _, err := os.Stat(snapshotPath); err != nil {
			// Try to download from mesh
			pw.writeProgress(fmt.Sprintf("Snapshot %s not found locally, downloading from mesh peers...", frameMeta.Rootfs))
			result, err := doDownloadSnap(frameMeta.Rootfs, pw, isTTY)
			if err != nil {
				log.Printf("create: auto-download of snapshot %s failed: %v", frameMeta.Rootfs, err)
				pw.writeResultWithUUID("error", "", fmt.Sprintf("failed to download snapshot: %v", err), "")
				return
			}
			if !result.AlreadyExists {
				pw.writeProgress("Downloaded snapshot from mesh peer")
			}
		}
	}

	pw.writeProgress("Creating frame...")

	// Assemble the frame's filesystem from the (already-written) sidecar.
	user := filepath.Base(filepath.Dir(framePath))
	sourceFrames, err := parseSourceFrames(user, req)
	if err != nil {
		pw.writeResultWithUUID("error", "", err.Error(), "")
		return
	}
	if err := buildFrameFS(framePath, frameMeta, sourceFrames); err != nil {
		pw.writeResultWithUUID("error", "", err.Error(), "")
		return
	}

	// Create the ref if requested
	if req.RefName != "" {
		if err := refStore.Create(req.RefName, uuid); err != nil {
			log.Printf("failed to create ref %s: %v", req.RefName, err)
		} else {
			log.Printf("Created ref %s -> %s", req.RefName, uuid)
		}
	}

	log.Printf("Created frame %s (UUID: %s) from snapshot spec %s", framePath, uuid, req.SnapshotSpec)
	pw.writeResultWithUUID("ok", uuid.String(), "", framePath)
}

// CreateStreamEvent is an event in the streaming create response
type CreateStreamEvent struct {
	Type    string `json:"type"`              // "progress" or "result"
	Message string `json:"message,omitempty"` // progress message
	Status  string `json:"status,omitempty"`  // "ok" or "error" (for result)
	UUID    string `json:"uuid,omitempty"`    // frame UUID (for result)
	Path    string `json:"path,omitempty"`    // frame path (for result)
}

// createProgressWriter wraps ResponseWriter to write progress events
type createProgressWriter struct {
	progressEmitter
}

func (pw *createProgressWriter) Write(p []byte) (n int, err error) {
	msg := strings.TrimSpace(string(p))
	if msg == "" {
		return len(p), nil
	}
	pw.writeProgress(msg)
	return len(p), nil
}

func (pw *createProgressWriter) writeProgress(msg string) {
	pw.emit(CreateStreamEvent{Type: "progress", Message: msg})
}

func (pw *createProgressWriter) writeResult(status, path, message string) {
	pw.emit(CreateStreamEvent{
		Type:    "result",
		Status:  status,
		Path:    path,
		Message: message,
	})
}

func (pw *createProgressWriter) writeResultWithUUID(status, uuid, message, path string) {
	pw.emit(CreateStreamEvent{
		Type:    "result",
		Status:  status,
		UUID:    uuid,
		Path:    path,
		Message: message,
	})
}

// createFrameFromSnapshot creates a new frame by cloning from a snapshot.
// This is similar to ensureRootFS but uses a specific snapshot ID instead of
// auto-detecting the source.
//
// If snapshotID contains ":" it's treated as a frame spec "rootfs:home:work".
func createFrameFromSnapshot(framePath, snapshotID string) error {
	return createFrame(framePath, snapshotID, "", "", "")
}

// createFrame creates a frame with explicit components.
// If homeSnap or workSnap are empty, empty subvolumes are created.
// If isolation is non-empty, it's stored in the frame metadata.
func createFrame(framePath, snapshotID, homeSnap, workSnap, isolation string) error {
	// Check if snapshotID is a frame spec
	rootfsSnap := snapshotID
	if isFrameSpec(snapshotID) {
		rootfsSnap, homeSnap, workSnap = parseFrameSpec(snapshotID)
	}

	// If we have any frame components, use the frame model
	if homeSnap != "" || workSnap != "" || strings.Contains(snapshotID, ":") {
		meta := &frames.Frame{
			Rootfs:    rootfsSnap,
			Home:      homeSnap,
			Work:      workSnap,
			Isolation: isolation,
		}
		// Write the sidecar first so ensureFrameFS can find it
		if err := writeFrameSidecar(framePath, meta); err != nil {
			return fmt.Errorf("write frame meta: %w", err)
		}
		if err := ensureFrameFS(framePath, meta); err != nil {
			return err
		}
		// Copy ts binary into the frame
		if err := copyTsBinary(framePath); err != nil {
			log.Printf("Warning: failed to copy ts binary to %s: %v", framePath, err)
		}
		return nil
	}

	// Legacy single-snapshot mode
	snapshotPath := filepath.Join(*flagSnapsDir, rootfsSnap)

	// Ensure the parent directory exists
	parentDir := filepath.Dir(framePath)
	if err := os.MkdirAll(parentDir, 0755); err != nil {
		return fmt.Errorf("creating parent directory: %w", err)
	}

	// Clone from the snapshot to the frame path
	if err := btrfsSnapshot(snapshotPath, framePath, false); err != nil {
		return err
	}

	// Write stamp file for the live filesystem
	// The stamp contains the snapshot ID we cloned from
	if err := writeStampFile(framePath, rootfsSnap); err != nil {
		log.Printf("Warning: failed to write stamp file for %s: %v", framePath, err)
	}

	// Copy ts binary into the frame
	if err := copyTsBinary(framePath); err != nil {
		log.Printf("Warning: failed to copy ts binary to %s: %v", framePath, err)
	}

	// Ensure the "user" account, sudoers, resolv.conf, and /tmp are set up.
	finalizeFrameRootfs(framePath)

	return nil
}

// buildFrameFS assembles a frame's on-disk filesystem (rootfs/home/work
// subvolumes) from a metadata sidecar that the caller has ALREADY written
// (e.g. via the per-user frames.Store). Unlike createFrame, it does not write
// the sidecar itself, so it is safe to call after frames.Store.Create without
// colliding on fs/<user>/<uuid>.jsonc.
func buildFrameFS(framePath string, meta *frames.Frame, sourceFrames ...[3]string) error {
	if len(sourceFrames) == 1 && (sourceFrames[0][0] != "" || sourceFrames[0][1] != "" || sourceFrames[0][2] != "") {
		if err := cloneLiveFrameComponents(framePath, meta, sourceFrames[0]); err != nil {
			return err
		}
	} else if err := ensureFrameFS(framePath, meta); err != nil {
		return err
	}
	if err := copyTsBinary(framePath); err != nil {
		log.Printf("Warning: failed to copy ts binary to %s: %v", framePath, err)
	}
	return nil
}

// handleServersJSONControl handles GET /ts/servers.json on the control socket
// This allows ts inside containers to access the mesh peer list
var globalMeshState *meshState

func handleServersJSONControl(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}

	if globalMeshState == nil {
		// Mesh not enabled, return empty list
		writeJSON(w, http.StatusOK, []meshPeer{})
		return
	}

	peers := globalMeshState.getPeersIncludingSelf()
	writeJSON(w, http.StatusOK, peers)
}

// WhoHasRequest is the request body for /who-has
type WhoHasRequest struct {
	SnapshotID string `json:"snapshot_id"`
}

// WhoHasResponse is the response from /who-has
type WhoHasResponse struct {
	Status string           `json:"status"`
	Peers  []WhoHasPeerInfo `json:"peers,omitempty"`
	Error  string           `json:"error,omitempty"`
}

// WhoHasPeerInfo represents a peer that has the snapshot
type WhoHasPeerInfo struct {
	Hostname string `json:"hostname"`
	URL      string `json:"url"`
}

// handleWhoHas handles POST /who-has - find which peers have a snapshot
func handleWhoHas(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req WhoHasRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.SnapshotID == "" {
		writeJSON(w, http.StatusBadRequest, WhoHasResponse{
			Status: "error",
			Error:  "snapshot_id is required",
		})
		return
	}

	// Get mesh peers
	if globalMeshState == nil {
		writeJSON(w, http.StatusOK, WhoHasResponse{
			Status: "error",
			Error:  "mesh not enabled",
		})
		return
	}

	meshPeers := globalMeshState.getPeersIncludingSelf()
	if len(meshPeers) == 0 {
		writeJSON(w, http.StatusOK, WhoHasResponse{
			Status: "error",
			Error:  "no mesh peers available",
		})
		return
	}

	// Convert to tsm.PeerInfo
	peers := make([]tsm.PeerInfo, len(meshPeers))
	for i, p := range meshPeers {
		peers[i] = tsm.PeerInfo{
			URL:      p.URL,
			Hostname: p.Hostname,
		}
	}

	// Check all peers for the snapshot. Use the mesh's tsnet-dialing HTTP
	// client so peer URLs in the *.ts.net domain are reachable over the
	// tailnet, not the host stack (which cannot route userspace tsnet).
	results := tsm.CheckPeersForSnapshot(peers, req.SnapshotID, globalMeshState.meshHTTPClient())

	// Filter to peers that have the snapshot
	var peersWithSnap []WhoHasPeerInfo
	for _, r := range results {
		if r.HasSnap {
			peersWithSnap = append(peersWithSnap, WhoHasPeerInfo{
				Hostname: r.Hostname,
				URL:      r.PeerURL,
			})
		}
	}

	writeJSON(w, http.StatusOK, WhoHasResponse{
		Status: "ok",
		Peers:  peersWithSnap,
	})
}

// DownloadSnapRequest is the request body for /download-snap
type DownloadSnapRequest struct {
	SnapshotID string `json:"snapshot_id"`
}

// DownloadSnapResponse is the response from /download-snap
type DownloadSnapResponse struct {
	Status       string `json:"status"`
	Message      string `json:"message,omitempty"`
	SnapshotPath string `json:"snapshot_path,omitempty"`
	AlreadyHad   bool   `json:"already_had,omitempty"`
}

// DownloadSnapStreamEvent is an event in the streaming download response
type DownloadSnapStreamEvent struct {
	Type         string `json:"type"`                    // "progress" or "result"
	Message      string `json:"message,omitempty"`       // progress message
	Status       string `json:"status,omitempty"`        // "ok" or "error" (for result)
	SnapshotPath string `json:"snapshot_path,omitempty"` // path (for result)
	AlreadyHad   bool   `json:"already_had,omitempty"`   // if already present
}

// handleDownloadSnap handles POST /download-snap - download a snapshot from mesh peers
func handleDownloadSnap(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var req DownloadSnapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.SnapshotID == "" {
		writeJSON(w, http.StatusBadRequest, DownloadSnapResponse{
			Status:  "error",
			Message: "snapshot_id is required",
		})
		return
	}

	// Check if streaming is requested
	stream := r.URL.Query().Get("stream") == "1"
	isTTY := r.URL.Query().Get("tty") == "1"

	if stream {
		handleDownloadSnapStreaming(w, req.SnapshotID, isTTY)
		return
	}

	// Non-streaming mode
	result, err := doDownloadSnap(req.SnapshotID, nil, false)
	if err != nil {
		log.Printf("download-snap failed for %s: %v", req.SnapshotID, err)
		writeJSON(w, http.StatusInternalServerError, DownloadSnapResponse{
			Status:  "error",
			Message: err.Error(),
		})
		return
	}

	writeJSON(w, http.StatusOK, DownloadSnapResponse{
		Status:       "ok",
		SnapshotPath: result.SnapshotPath,
		AlreadyHad:   result.AlreadyExists,
	})
}

// handleDownloadSnapStreaming handles streaming download with progress
func handleDownloadSnapStreaming(w http.ResponseWriter, snapshotID string, isTTY bool) {
	w.Header().Set("Content-Type", "application/x-ndjson")

	// Enable streaming mode immediately
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	pw := &downloadProgressWriter{newProgressEmitter(w)}

	result, err := doDownloadSnap(snapshotID, pw, isTTY)
	if err != nil {
		log.Printf("download-snap failed for %s: %v", snapshotID, err)
		pw.encoder.Encode(DownloadSnapStreamEvent{
			Type:    "result",
			Status:  "error",
			Message: err.Error(),
		})
		return
	}

	pw.encoder.Encode(DownloadSnapStreamEvent{
		Type:         "result",
		Status:       "ok",
		SnapshotPath: result.SnapshotPath,
		AlreadyHad:   result.AlreadyExists,
	})
}

// downloadProgressWriter wraps ResponseWriter to write progress events
type downloadProgressWriter struct {
	progressEmitter
}

func (pw *downloadProgressWriter) Write(p []byte) (n int, err error) {
	msg := strings.TrimSpace(string(p))
	if msg == "" {
		return len(p), nil
	}
	if err := pw.emit(DownloadSnapStreamEvent{Type: "progress", Message: msg}); err != nil {
		return 0, err
	}
	return len(p), nil
}

// doDownloadSnap performs the actual download operation using TSM/TSC format.
func doDownloadSnap(snapshotID string, progressWriter io.Writer, isTTY bool) (*tsm.DownloadResult, error) {
	// Check if snapshot already exists
	snapshotPath := filepath.Join(*flagSnapsDir, snapshotID)
	if _, err := os.Stat(snapshotPath); err == nil {
		return &tsm.DownloadResult{
			SnapshotPath:  snapshotPath,
			AlreadyExists: true,
		}, nil
	}

	// Get mesh peers
	if globalMeshState == nil {
		return nil, fmt.Errorf("mesh not enabled")
	}

	meshPeers := globalMeshState.getPeers()
	if len(meshPeers) == 0 {
		return nil, fmt.Errorf("no mesh peers available")
	}

	// Convert to tsm.PeerInfo
	peers := make([]tsm.PeerInfo, len(meshPeers))
	for i, p := range meshPeers {
		peers[i] = tsm.PeerInfo{
			URL:      p.URL,
			Hostname: p.Hostname,
		}
	}

	// Find a peer with the snapshot. Use the mesh's tsnet-dialing HTTP client
	// so peer URLs in the *.ts.net domain are reachable over the tailnet.
	meshClient := globalMeshState.meshHTTPClient()
	results := tsm.CheckPeersForSnapshot(peers, snapshotID, meshClient)
	var peersWithSnap []tsm.PeerResult
	for _, r := range results {
		if r.HasSnap {
			peersWithSnap = append(peersWithSnap, r)
		}
	}

	if len(peersWithSnap) == 0 {
		return nil, fmt.Errorf("no peer has snapshot %s", snapshotID)
	}

	// Sort by hostname for determinism, pick first
	sort.Slice(peersWithSnap, func(i, j int) bool {
		return peersWithSnap[i].Hostname < peersWithSnap[j].Hostname
	})

	peer := peersWithSnap[0]
	baseURL := strings.TrimSuffix(peer.PeerURL, "/")

	// Download using TSM/TSC format
	opts := tsm.DownloadOptions{
		SnapshotID:     snapshotID,
		SnapsDir:       *flagSnapsDir,
		BaseURL:        baseURL,
		ProgressWriter: progressWriter,

		// Use the same tsnet-dialing HTTP client so chunk/stamp/tsm/tsc
		// fetches reach the peer over the tailnet, not the host stack.
		HTTPClient: meshClient,

		// Create the target directory as a btrfs subvolume.
		CreateTargetDir: func(path, parentStamp string) error {
			return createDownloadTargetDir(path, parentStamp, progressWriter)
		},

		// Clean up using btrfs subvolume delete since we created a subvolume
		CleanupTargetDir: func(path string) {
			btrfsutil.DeleteSubvol(path) // best effort
		},

		// Delete files that exist in the cloned parent but not in the new snapshot
		PrepareForFiles: func(targetDir string, fileList []string) error {
			return prepareDownloadDir(targetDir, fileList, progressWriter)
		},
	}

	return tsm.Download(opts)
}

// createDownloadTargetDir creates a btrfs subvolume for downloading a snapshot.
// If parentStamp (or one of its historical parents) exists locally as a subvolume,
// we clone from it instead of creating an empty subvolume - this allows unchanged
// files to be skipped during download.
func createDownloadTargetDir(path, parentStamp string, progress io.Writer) error {
	// Walk the parent chain to find a local ancestor we can clone from
	localAncestor := findLocalAncestor(parentStamp)

	if localAncestor != "" {
		// Clone from the local ancestor
		if progress != nil {
			fmt.Fprintf(progress, "Cloning from local ancestor %s...\n", filepath.Base(localAncestor))
		}
		return btrfsSnapshot(localAncestor, path, false)
	}

	// No local ancestor found, create a fresh subvolume
	return btrfsCreateSubvol(path)
}

// findLocalAncestor walks the parent chain starting from stampID and returns
// the path to the first snapshot that exists locally as a btrfs subvolume.
// Returns empty string if no local ancestor is found.
func findLocalAncestor(stampID string) string {
	// Limit the search depth to avoid infinite loops from circular references
	const maxDepth = 100

	currentID := stampID
	for i := 0; i < maxDepth && currentID != "" && currentID != "1"; i++ {
		snapPath := filepath.Join(*flagSnapsDir, currentID)

		// Check if this snapshot exists locally and is a btrfs subvolume
		if _, err := os.Stat(snapPath); err == nil {
			if isSubvolume(snapPath) {
				return snapPath
			}
			// Exists but not a subvolume - check its parent instead
		}

		// Look up this snapshot's parent from its stamp file
		currentID = readStampFile(snapPath)
	}

	// Also check if the base "1" snapshot exists (common ancestor for all)
	basePath := filepath.Join(*flagSnapsDir, "1")
	if _, err := os.Stat(basePath); err == nil && isSubvolume(basePath) {
		return basePath
	}

	return ""
}

// prepareDownloadDir removes files from targetDir that are not in fileList.
// This is used when we've cloned from a parent snapshot and need to delete
// files that were removed in the new snapshot.
func prepareDownloadDir(targetDir string, fileList []string, progress io.Writer) error {
	// Build a set of files that should exist
	shouldExist := make(map[string]bool)
	for _, f := range fileList {
		shouldExist[f] = true
		// Also mark parent directories as "should exist" to avoid deleting them
		dir := filepath.Dir(f)
		for dir != "." && dir != "/" {
			shouldExist[dir] = true
			dir = filepath.Dir(dir)
		}
	}

	// Walk the directory and find files to delete
	var toDelete []string
	err := filepath.Walk(targetDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if path == targetDir {
			return nil
		}

		relPath, err := filepath.Rel(targetDir, path)
		if err != nil {
			return err
		}

		if !shouldExist[relPath] {
			toDelete = append(toDelete, path)
			if info.IsDir() {
				return filepath.SkipDir // Don't recurse into directories we'll delete
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("scanning directory: %w", err)
	}

	// Delete files/dirs that shouldn't exist (in reverse order to handle nested dirs)
	for i := len(toDelete) - 1; i >= 0; i-- {
		path := toDelete[i]
		if err := os.RemoveAll(path); err != nil {
			log.Printf("Warning: failed to remove %s: %v", path, err)
		}
	}

	if len(toDelete) > 0 && progress != nil {
		fmt.Fprintf(progress, "Removed %d files/dirs not in new snapshot\n", len(toDelete))
	}

	return nil
}

// createSnapshot creates a read-only snapshot of the given rootFS in snaps-dir.
// Returns the snapshot ID (based on the fidx checksum). If progressWriter is
// non-nil, progress updates are written to it. This is the whole-frame
// convenience form (no subdir); production handlers call createSnapshotSubdir
// directly, but it remains the entry point used by the e2e tests.
func createSnapshot(rootFS string, progress *threeSnapProgress) (string, error) {
	return createSnapshotSubdir(rootFS, "", progress)
}

// createSnapshotSubdir is createSnapshot with optional subdir support. When
// subdir is non-empty, only that subtree (re-rooted) is snapshotted and a
// single snapshot ID is returned; the frame's own stamp/metadata are left
// untouched, so this can be used to assemble a snap from a portion of a
// container's filesystem.
func createSnapshotSubdir(rootFS, subdir string, progress *threeSnapProgress) (string, error) {
	if subdir != "" {
		clean, err := snapsubdir.Validate(subdir)
		if err != nil {
			return "", err
		}
		// Inherit the frame's taints, but index the subtree in full (no
		// parent stamp, since the re-rooted paths don't match any parent).
		frameMeta, _ := readFrameSidecar(rootFS)
		var frameTaints []string
		if frameMeta != nil {
			frameTaints = frameMeta.Taints
		}
		// For subdir snaps, use root callback (subdir is a single snap)
		var cb func(tsm.IndexerStats)
		if progress != nil {
			cb = progress.RootCallback()
		}
		return createSnapshotWithTaintsSubdir(rootFS, clean, "", frameTaints, cb)
	}

	// Three-component frame: snapshot root, home, and work
	homePath := filepath.Join(rootFS, "home")
	workPath := filepath.Join(rootFS, "work")

	// Read the frame metadata for taints
	frameMeta, _ := readFrameSidecar(rootFS)
	var frameTaints []string
	if frameMeta != nil {
		frameTaints = frameMeta.Taints
	}

	// Read the base stamp from the source rootFS to find parent snapshot
	baseStampID := readStampFile(rootFS)
	if baseStampID == "" {
		baseStampID = "1" // default
	}

	// Snapshot the rootfs (btrfs automatically excludes nested subvolumes)
	var rootCb func(tsm.IndexerStats)
	if progress != nil {
		rootCb = progress.RootCallback()
	}
	rootfsID, err := createSnapshotWithTaints(rootFS, baseStampID, frameTaints, rootCb)
	if err != nil {
		return "", fmt.Errorf("snapshot rootfs: %w", err)
	}

	// Update the source rootFS's stamp to point to the new snapshot
	if err := writeStampFile(rootFS, rootfsID); err != nil {
		log.Printf("Warning: failed to update stamp file for %s: %v", rootFS, err)
	}

	// Snapshot home (must be a subvolume)
	if !isSubvolume(homePath) {
		return "", fmt.Errorf("home is not a subvolume: %s", homePath)
	}
	homeID := ""
	if !isDirEmpty(homePath) {
		homeParent := ""
		if frameMeta != nil && frameMeta.Home != "" {
			homeParent = frameMeta.Home
		}
		var homeCb func(tsm.IndexerStats)
		if progress != nil {
			homeCb = progress.HomeCallback()
		}
		homeID, err = createSnapshotWithTaints(homePath, homeParent, frameTaints, homeCb)
		if err != nil {
			return "", fmt.Errorf("snapshot home: %w", err)
		}
	}

	// Snapshot work (must be a subvolume)
	if !isSubvolume(workPath) {
		return "", fmt.Errorf("work is not a subvolume: %s", workPath)
	}
	workID := ""
	if !isDirEmpty(workPath) {
		workParent := ""
		if frameMeta != nil && frameMeta.Work != "" {
			workParent = frameMeta.Work
		}
		var workCb func(tsm.IndexerStats)
		if progress != nil {
			workCb = progress.WorkCallback()
		}
		workID, err = createSnapshotWithTaints(workPath, workParent, frameTaints, workCb)
		if err != nil {
			return "", fmt.Errorf("snapshot work: %w", err)
		}
	}

	// Update frame metadata with new snap IDs. Only update Home/Work if we
	// actually snapped them (i.e., they were non-empty). This preserves the
	// previous snap ID for incremental indexing on subsequent snaps when the
	// subvolume happens to be empty this time.
	if frameMeta == nil {
		frameMeta = &frames.Frame{}
	}
	frameMeta.Rootfs = rootfsID
	if homeID != "" {
		frameMeta.Home = homeID
	}
	if workID != "" {
		frameMeta.Work = workID
	}
	if err := writeFrameSidecar(rootFS, frameMeta); err != nil {
		log.Printf("Warning: failed to update frame sidecar for %s: %v", rootFS, err)
	}

	// Emit final progress
	if progress != nil {
		progress.Final()
	}

	// Return frame spec format: rootfs:home:work
	// Use "nil" for empty components to avoid ambiguity with colons
	homeStr := homeID
	if homeStr == "" {
		homeStr = "nil"
	}
	workStr := workID
	if workStr == "" {
		workStr = "nil"
	}
	return fmt.Sprintf("%s:%s:%s", rootfsID, homeStr, workStr), nil
}

// loadParentManifest loads the TSM and TSC manifests for the given parent
// snapshot ID from the snaps directory, for use as the incremental-indexing
// baseline. It returns (nil, nil) when the parent has no usable manifest
// (e.g. an empty/base stamp or a snapshot that predates manifests); callers
// then fall back to a full re-index.
func loadParentManifest(parentStampID string) (*tsm.TSMReader, *tsm.TSCReader) {
	if parentStampID == "" {
		return nil, nil
	}
	base := filepath.Join(*flagSnapsDir, parentStampID)
	parentTSM, err := tsm.ReadTSM(base + ".tsm")
	if err != nil {
		return nil, nil
	}
	parentTSC, err := tsm.ReadTSC(base + ".tsc")
	if err != nil {
		return nil, nil
	}
	return parentTSM, parentTSC
}

// createSnapshotWithTaints creates a read-only snapshot of source with the
// given explicit taints. If taints is nil, taints are inherited from the parent
// snap.
func createSnapshotWithTaints(source, parentStampID string, taints []string, progressCallback func(tsm.IndexerStats)) (string, error) {
	return createSnapshotWithTaintsSubdir(source, "", parentStampID, taints, progressCallback)
}

// createSnapshotWithTaintsSubdir creates a read-only snapshot in snaps-dir and
// generates its tsm/tsc manifests, returning the content-addressable snap ID.
// It is the synchronous (capture + index + finalize in one call) path used by
// callers that need the ID immediately (e.g. ts download-docker). The
// interactive ts snap path instead captures and enqueues background indexing
// via captureSnapJob (see snapqueue.go).
//
// When subdir is non-empty, only that subtree is snapshotted and indexed (the
// whole subvolume is snapshotted first, then pruned to the subtree); the
// resulting snapshot ID is the content hash of just that subtree.
func createSnapshotWithTaintsSubdir(source, subdir, parentStampID string, taints []string, progressCallback func(tsm.IndexerStats)) (string, error) {
	tmpPath, err := captureSubvol(source, subdir)
	if err != nil {
		return "", err
	}
	return indexAndFinalizeSubvol(tmpPath, subdir, parentStampID, taints, progressCallback)
}

// meshPort is the HTTP port for mesh discovery (TSTS in leetspeak = 7575)
const meshPort = 7575

// MeshPing is the JSON format for /ts/ping requests and responses
type MeshPing struct {
	URL      string `json:"url"`      // Full URL including tsnet FQDN, e.g., "http://host.xxx.ts.net:7575"
	Hostname string `json:"hostname"` // Just the hostname part
}

// meshPeer tracks a peer that has successfully pinged or been pinged
type meshPeer struct {
	URL      string    `json:"url"`
	Hostname string    `json:"hostname"`
	LastSeen time.Time `json:"last_seen"`
}

// meshState tracks mesh discovery state
type meshState struct {
	mu     sync.Mutex
	myURL  string
	myFQDN string
	peers  map[string]*meshPeer // keyed by hostname

	// lastStatus is the most recent Tailscale node-map snapshot, refreshed by
	// the ping loop on each cycle. handleTsPing consults it to map an incoming
	// peer's IP to its authoritative DNSName instead of trusting the hostname
	// the remote advertises in its MeshPing (which can be stale). nil in test
	// mode (no tsnet), where there is no node map and the advertised loopback
	// URL is the real endpoint.
	lastStatus *ipnstate.Status

	// httpClient dials through tsnet (srv.Dial) so that peer URLs in the
	// *.ts.net domain are reachable. It is nil in test mode (no tsnet), where
	// peer URLs are loopback and http.DefaultClient works. Callers that talk
	// to mesh peers (who-has, download-snap) MUST use this client, not a plain
	// http.Client/DefaultClient: the host network stack cannot resolve or
	// route tsnet's userspace .ts.net addresses, so lookups would silently
	// fail with connection refused (and checkURLExists treats that as "peer
	// doesn't have the snap", making who-has return empty with no error).
	httpClient *http.Client
}

func newMeshState(myFQDN string) *meshState {
	myURL := ""
	if myFQDN != "" {
		myURL = fmt.Sprintf("http://%s:%d", myFQDN, meshPort)
	}
	return &meshState{
		myURL:  myURL,
		myFQDN: myFQDN,
		peers:  make(map[string]*meshPeer),
	}
}

// meshHTTPClient returns the mesh-state's tsnet-dialing HTTP client for use
// by mesh operations that must reach peers over the tailnet. It falls back to
// http.DefaultClient when the mesh has no tsnet transport (test mode), where
// peer URLs are loopback addresses the host stack can reach directly.
func (m *meshState) meshHTTPClient() *http.Client {
	if m != nil && m.httpClient != nil {
		return m.httpClient
	}
	return http.DefaultClient
}

// refreshSelf updates our own advertised mesh identity from the latest
// Tailscale status. tsnet is the source of truth for our own hostname: the
// control server pushes renames to it, and status.Self.DNSName reports the
// current value, so reading it on each ping cycle (rather than caching it
// once at startup) means a server-side rename is picked up automatically and
// we never advertise an obsolete name. The result is mirrored into the global
// hostname cache that VM-session creation consults, so freshly-started VMs
// get the current name too.
func (m *meshState) refreshSelf(status *ipnstate.Status) {
	if status == nil || status.Self == nil || status.Self.DNSName == "" {
		return
	}
	fqdn := strings.TrimSuffix(status.Self.DNSName, ".")
	if fqdn == "" {
		return
	}

	changed := false
	m.mu.Lock()
	if m.myFQDN != fqdn || m.myURL == "" {
		m.myFQDN = fqdn
		m.myURL = fmt.Sprintf("http://%s:%d", fqdn, meshPort)
		changed = true
	}
	m.mu.Unlock()
	if !changed {
		return
	}

	globalTsnetHostnameMu.Lock()
	globalTsnetHostname = fqdn
	globalTsnetHostnameMu.Unlock()
	log.Printf("Mesh: refreshed local FQDN to %s", fqdn)
}

// setNodeMap caches the latest Tailscale status so inbound /ts/ping handlers
// can resolve a connecting peer's real DNSName from its IP (see
// peerDNSNameForIP) rather than trusting the hostname it advertises.
func (m *meshState) setNodeMap(status *ipnstate.Status) {
	m.mu.Lock()
	m.lastStatus = status
	m.mu.Unlock()
}

// selfURL returns our current advertised mesh URL and FQDN under the mesh
// lock. myFQDN/myURL are set at startup by newMeshState and then refreshed from
// tsnet status by refreshSelf on each ping cycle; this accessor lets callers
// (handleTsPing, pingAllPeers, handleIndex) read them without racing with
// refreshSelf.
func (m *meshState) selfURL() (myURL, myFQDN string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.myURL, m.myFQDN
}

// peerDNSNameForIP returns the authoritative FQDN (without trailing dot) of
// the Tailscale peer that owns the given "ip" or "ip:port" address, looked up
// in the most recent node map cached by setNodeMap. It returns "" if no node
// map is available (e.g. test mode, which has no tsnet) or no peer matches.
// handleTsPing uses this to avoid trusting a remote's self-advertised
// hostname, which can be stale after a server-side rename.
func (m *meshState) peerDNSNameForIP(addr string) string {
	host := addr
	if i := strings.LastIndex(addr, ":"); i != -1 {
		host = addr[:i]
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}

	m.mu.Lock()
	st := m.lastStatus
	m.mu.Unlock()
	if st == nil {
		return ""
	}

	lookup := func(ps *ipnstate.PeerStatus) string {
		if ps == nil {
			return ""
		}
		for _, p := range ps.TailscaleIPs {
			if p == ip {
				return strings.TrimSuffix(ps.DNSName, ".")
			}
		}
		return ""
	}
	if v := lookup(st.Self); v != "" {
		return v
	}
	for _, p := range st.Peer {
		if v := lookup(p); v != "" {
			return v
		}
	}
	return ""
}

// recordPeer records or updates a peer that has been seen
func (m *meshState) recordPeer(ping MeshPing) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.peers[ping.Hostname] = &meshPeer{
		URL:      ping.URL,
		Hostname: ping.Hostname,
		LastSeen: time.Now(),
	}
}

// getPeers returns a list of all known peers (excluding self)
func (m *meshState) getPeers() []meshPeer {
	m.mu.Lock()
	defer m.mu.Unlock()

	result := make([]meshPeer, 0, len(m.peers))
	for _, p := range m.peers {
		result = append(result, *p)
	}
	return result
}

// getPeersIncludingSelf returns a list of all known peers plus the local node.
// This is used by who-has to also check if the snapshot exists locally.
func (m *meshState) getPeersIncludingSelf() []meshPeer {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Start with self if we have a URL
	result := make([]meshPeer, 0, len(m.peers)+1)
	if m.myURL != "" {
		result = append(result, meshPeer{
			URL:      m.myURL,
			Hostname: m.myFQDN,
			LastSeen: time.Now(),
		})
	}

	// Add all known peers
	for _, p := range m.peers {
		result = append(result, *p)
	}
	return result
}

// handleTsPing handles POST /ts/ping - receive a ping from another node
func (m *meshState) handleTsPing(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodPost) {
		return
	}

	var ping MeshPing
	if err := json.NewDecoder(r.Body).Decode(&ping); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if ping.URL == "" || ping.Hostname == "" {
		http.Error(w, "url and hostname required", http.StatusBadRequest)
		return
	}

	// Don't trust the hostname/URL the remote advertises about itself. It is a
	// cache the remote captured at some point (possibly before a server-side
	// rename) and can be stale, pointing at a DNS name that no longer
	// resolves — which silently breaks who-has and download-snap. The
	// authoritative identity is the DNSName our own Tailscale node map holds
	// for the IP that actually connected to us. We only fall back to the
	// advertised values when there is no node map to consult (test mode: no
	// tsnet, where the injected loopback URL is the real endpoint).
	identity := ping
	if fqdn := m.peerDNSNameForIP(r.RemoteAddr); fqdn != "" {
		identity.Hostname = fqdn
		identity.URL = fmt.Sprintf("http://%s:%d", fqdn, meshPort)
	}

	// Record this peer
	m.recordPeer(identity)
	log.Printf("Mesh ping received from %s (advertised %q)", identity.Hostname, ping.Hostname)

	// Respond with our own authoritative identity, kept fresh from tsnet by
	// refreshSelf rather than a once-at-startup cache.
	myURL, myFQDN := m.selfURL()
	resp := MeshPing{
		URL:      myURL,
		Hostname: myFQDN,
	}

	writeJSON(w, http.StatusOK, resp)
}

// handleServersJSON handles GET /ts/servers.json - list known peers
func (m *meshState) handleServersJSON(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, http.MethodGet) {
		return
	}

	peers := m.getPeers()
	writeJSON(w, http.StatusOK, peers)
}

// handleIndex handles GET / - show web UI
func (m *meshState) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	peers := m.getPeers()
	myURL, _ := m.selfURL()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head>
<title>Thundersnap Mesh</title>
<style>
body { font-family: sans-serif; margin: 2em; }
table { border-collapse: collapse; }
th, td { border: 1px solid #ccc; padding: 0.5em 1em; text-align: left; }
th { background: #f0f0f0; }
.stale { color: #999; }
</style>
</head>
<body>
<h1>Thundersnap Mesh</h1>
<p>My URL: <code>%s</code></p>
<h2>Known Peers (%d)</h2>
`, myURL, len(peers))

	if len(peers) == 0 {
		fmt.Fprintf(w, "<p>No peers discovered yet.</p>")
	} else {
		fmt.Fprintf(w, `<table>
<tr><th>Hostname</th><th>URL</th><th>Last Seen</th></tr>
`)
		for _, p := range peers {
			age := time.Since(p.LastSeen)
			class := ""
			if age > 2*time.Minute {
				class = ` class="stale"`
			}
			fmt.Fprintf(w, `<tr%s><td>%s</td><td><a href="%s">%s</a></td><td>%s ago</td></tr>
`, class, p.Hostname, p.URL, p.URL, age.Round(time.Second))
		}
		fmt.Fprintf(w, "</table>\n")
	}

	fmt.Fprintf(w, `<p><a href="/ts/servers.json">JSON API</a></p>
</body>
</html>
`)
}

// pingLoop runs the mesh discovery loop
func (m *meshState) pingLoop(ctx context.Context, srv *tsnet.Server, lc *tailscale.LocalClient) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	// Use the mesh state's tsnet-dialing HTTP client, which is shared with the
	// who-has/download-snap fetch paths so discovery and lookup use the same
	// transport (and can both reach *.ts.net over the tailnet).
	tsClient := m.meshHTTPClient()

	// Run immediately, then on ticker
	m.pingAllPeers(ctx, lc, tsClient)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.pingAllPeers(ctx, lc, tsClient)
		}
	}
}

// pingAllPeers discovers all Tailscale nodes and pings them
func (m *meshState) pingAllPeers(ctx context.Context, lc *tailscale.LocalClient, tsClient *http.Client) {
	status, err := lc.Status(ctx)
	if err != nil {
		log.Printf("Mesh: failed to get tailscale status: %v", err)
		return
	}

	// Refresh our own advertised identity from tsnet (so a server-side rename
	// is picked up instead of trusting a once-at-startup cache) and cache the
	// node map so inbound /ts/ping handlers resolve peers authoritatively.
	// See refreshSelf and peerDNSNameForIP.
	m.refreshSelf(status)
	m.setNodeMap(status)

	// Get our own tags and user ID
	var myTags []string
	var myUserID tailcfg.UserID
	if status.Self != nil {
		if status.Self.Tags != nil {
			myTags = status.Self.Tags.AsSlice()
		}
		myUserID = status.Self.UserID
	}

	// Build our ping message from the now-refreshed identity.
	myURL, myFQDN := m.selfURL()
	ping := MeshPing{
		URL:      myURL,
		Hostname: myFQDN,
	}
	pingBody, _ := json.Marshal(ping)

	// Ping peers that match our tags or user
	for _, peer := range status.Peer {
		if peer.DNSName == "" {
			continue
		}
		// Skip ourselves
		fqdn := strings.TrimSuffix(peer.DNSName, ".")
		if fqdn == myFQDN {
			continue
		}

		// Filter: only ping peers that are in our "mesh group"
		if !shouldPingPeer(myTags, myUserID, peer) {
			continue
		}

		go m.pingPeer(ctx, fqdn, pingBody, tsClient)
	}
}

// shouldPingPeer returns true if the peer should be pinged based on tag/user matching.
// If we are tagged: peer must share at least one tag with us.
// If we are not tagged: peer must have the same user ID and no tags.
func shouldPingPeer(myTags []string, myUserID tailcfg.UserID, peer *ipnstate.PeerStatus) bool {
	var peerTags []string
	if peer.Tags != nil {
		peerTags = peer.Tags.AsSlice()
	}

	if len(myTags) > 0 {
		// We are tagged: peer must share at least one tag
		for _, myTag := range myTags {
			for _, peerTag := range peerTags {
				if myTag == peerTag {
					return true
				}
			}
		}
		return false
	}

	// We are not tagged: peer must have same user and no tags
	return len(peerTags) == 0 && peer.UserID == myUserID
}

// pingPeer sends a ping to a single peer using the tsnet HTTP client
func (m *meshState) pingPeer(ctx context.Context, fqdn string, pingBody []byte, tsClient *http.Client) {
	url := fmt.Sprintf("http://%s:%d/ts/ping", fqdn, meshPort)
	log.Printf("Mesh: pinging %s", fqdn)

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(pingBody))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := tsClient.Do(req)
	if err != nil {
		// Peer might not be running thundersnapd, that's fine
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	var peerPing MeshPing
	if err := json.NewDecoder(resp.Body).Decode(&peerPing); err != nil {
		return
	}

	// The peer must respond with a well-formed MeshPing so we only record
	// nodes actually running thundersnapd's mesh service — but we discard the
	// remote's self-reported hostname/URL. That value is a cache the remote
	// may have captured before a server-side rename, and can point at a DNS
	// name that no longer resolves; if who-has/download-snap used it they'd
	// silently fail (connection refused looks like "peer lacks the snap").
	// The authoritative identity is the DNSName we pulled from our own
	// Tailscale node map and used to dial above.
	if peerPing.URL == "" || peerPing.Hostname == "" {
		return
	}

	m.recordPeer(MeshPing{
		URL:      fmt.Sprintf("http://%s:%d", fqdn, meshPort),
		Hostname: fqdn,
	})
	log.Printf("Mesh ping successful: %s", fqdn)
}

// bupdateFileServer serves files from -snaps-dir with range request support
type bupdateFileServer struct {
	root string
}

func (fs *bupdateFileServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Clean the path to prevent directory traversal
	cleanPath := filepath.Clean(r.URL.Path)
	if strings.HasPrefix(cleanPath, "..") {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}

	fullPath := filepath.Join(fs.root, cleanPath)

	// Ensure the path is within root
	if !strings.HasPrefix(fullPath, fs.root) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}

	// Use Lstat to check file type without following symlinks
	stat, err := os.Lstat(fullPath)
	if err != nil {
		if os.IsNotExist(err) {
			http.Error(w, "not found", http.StatusNotFound)
		} else {
			http.Error(w, "error stating file", http.StatusInternalServerError)
		}
		return
	}

	mode := stat.Mode()

	// Only allow regular files and symlinks
	if !mode.IsRegular() && mode&os.ModeSymlink == 0 {
		http.Error(w, "not a regular file or symlink", http.StatusForbidden)
		return
	}

	// Handle symlinks: return the readlink() result as content
	if mode&os.ModeSymlink != 0 {
		target, err := os.Readlink(fullPath)
		if err != nil {
			http.Error(w, "error reading symlink", http.StatusInternalServerError)
			return
		}

		content := []byte(target)
		fileSize := int64(len(content))

		rangeHeader := r.Header.Get("Range")
		if rangeHeader == "" {
			w.Header().Set("Content-Length", strconv.FormatInt(fileSize, 10))
			w.Header().Set("Accept-Ranges", "bytes")
			w.WriteHeader(http.StatusOK)
			w.Write(content)
			return
		}

		// Handle range request for symlink content
		start, end, err := parseRangeHeader(rangeHeader, fileSize)
		if err != nil {
			http.Error(w, "invalid range", http.StatusRequestedRangeNotSatisfiable)
			return
		}

		contentLength := end - start + 1
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, fileSize))
		w.Header().Set("Content-Length", strconv.FormatInt(contentLength, 10))
		w.Header().Set("Accept-Ranges", "bytes")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(content[start : end+1])
		return
	}

	// Regular file: open with O_NOFOLLOW and O_NONBLOCK
	fd, err := syscall.Open(fullPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if err == syscall.ELOOP {
			http.Error(w, "unexpected symlink", http.StatusForbidden)
		} else if err == syscall.ENOENT {
			http.Error(w, "not found", http.StatusNotFound)
		} else {
			http.Error(w, "error opening file", http.StatusInternalServerError)
		}
		return
	}
	f := os.NewFile(uintptr(fd), fullPath)
	defer f.Close()

	fileSize := stat.Size()

	// Check for Range header
	rangeHeader := r.Header.Get("Range")
	if rangeHeader == "" {
		// No range request - serve entire file
		w.Header().Set("Content-Length", strconv.FormatInt(fileSize, 10))
		w.Header().Set("Accept-Ranges", "bytes")
		w.WriteHeader(http.StatusOK)
		io.Copy(w, f)
		return
	}

	// Parse Range header
	start, end, err := parseRangeHeader(rangeHeader, fileSize)
	if err != nil {
		http.Error(w, "invalid range", http.StatusRequestedRangeNotSatisfiable)
		return
	}

	// Seek to start position
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		http.Error(w, "seek error", http.StatusInternalServerError)
		return
	}

	// Calculate content length
	contentLength := end - start + 1

	// Set headers for partial content
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, fileSize))
	w.Header().Set("Content-Length", strconv.FormatInt(contentLength, 10))
	w.Header().Set("Accept-Ranges", "bytes")
	w.WriteHeader(http.StatusPartialContent)

	// Copy the requested range
	io.CopyN(w, f, contentLength)
}

// btrfsMagic is the btrfs superblock magic returned by statfs(2). It is
// BTRFS_SUPER_MAGIC from <linux/magic.h>.
const btrfsMagic = 0x9123683E

// checkBtrfsFilesystems verifies that both directories exist, are on btrfs,
// and are on the same btrfs filesystem (required for subvolume snapshots).
func checkBtrfsFilesystems(fsDir, snapsDir string) error {
	// Ensure both directories exist
	if err := os.MkdirAll(fsDir, 0755); err != nil {
		return fmt.Errorf("creating fs-dir %s: %w", fsDir, err)
	}
	if err := os.MkdirAll(snapsDir, 0755); err != nil {
		return fmt.Errorf("creating snaps-dir %s: %w", snapsDir, err)
	}

	// Check that fs-dir is on btrfs
	var fsDirStatfs syscall.Statfs_t
	if err := syscall.Statfs(fsDir, &fsDirStatfs); err != nil {
		return fmt.Errorf("statfs on fs-dir %s: %w", fsDir, err)
	}
	if fsDirStatfs.Type != btrfsMagic {
		return fmt.Errorf("data-dir fs %s is not on a btrfs filesystem (type=0x%x, need btrfs=0x%x)", fsDir, fsDirStatfs.Type, btrfsMagic)
	}

	// Check that snaps-dir is on btrfs
	var snapsDirStatfs syscall.Statfs_t
	if err := syscall.Statfs(snapsDir, &snapsDirStatfs); err != nil {
		return fmt.Errorf("statfs on snaps-dir %s: %w", snapsDir, err)
	}
	if snapsDirStatfs.Type != btrfsMagic {
		return fmt.Errorf("data-dir snaps %s is not on a btrfs filesystem (type=0x%x, need btrfs=0x%x)", snapsDir, snapsDirStatfs.Type, btrfsMagic)
	}

	// Check that both are on the same filesystem by comparing device IDs
	var fsDirStat syscall.Stat_t
	if err := syscall.Stat(fsDir, &fsDirStat); err != nil {
		return fmt.Errorf("stat on fs-dir %s: %w", fsDir, err)
	}

	var snapsDirStat syscall.Stat_t
	if err := syscall.Stat(snapsDir, &snapsDirStat); err != nil {
		return fmt.Errorf("stat on snaps-dir %s: %w", snapsDir, err)
	}

	if fsDirStat.Dev != snapsDirStat.Dev {
		return fmt.Errorf("data-dir fs and snaps must be on the same btrfs filesystem for subvolume snapshots; fs device=%d, snaps device=%d", fsDirStat.Dev, snapsDirStat.Dev)
	}

	return nil
}

// parseRangeHeader parses a Range header like "bytes=0-99" and returns start and end positions.
func parseRangeHeader(header string, fileSize int64) (start, end int64, err error) {
	// Must start with "bytes="
	if !strings.HasPrefix(header, "bytes=") {
		return 0, 0, fmt.Errorf("invalid range prefix")
	}

	rangeSpec := strings.TrimPrefix(header, "bytes=")

	// Split on comma for multiple ranges (we only support single range)
	ranges := strings.Split(rangeSpec, ",")
	if len(ranges) != 1 {
		return 0, 0, fmt.Errorf("multiple ranges not supported")
	}

	// Parse the range
	parts := strings.Split(strings.TrimSpace(ranges[0]), "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid range format")
	}

	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])

	if startStr == "" {
		// Suffix range: -500 means last 500 bytes
		if endStr == "" {
			return 0, 0, fmt.Errorf("invalid range: empty")
		}
		suffixLen, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid suffix length")
		}
		start = fileSize - suffixLen
		if start < 0 {
			start = 0
		}
		end = fileSize - 1
	} else {
		// Regular range: start-end
		start, err = strconv.ParseInt(startStr, 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid start")
		}

		if endStr == "" {
			// Open-ended range: start-
			end = fileSize - 1
		} else {
			end, err = strconv.ParseInt(endStr, 10, 64)
			if err != nil {
				return 0, 0, fmt.Errorf("invalid end")
			}
		}
	}

	// Validate range
	if start < 0 || start >= fileSize {
		return 0, 0, fmt.Errorf("start out of range")
	}
	if end >= fileSize {
		end = fileSize - 1
	}
	if start > end {
		return 0, 0, fmt.Errorf("start > end")
	}

	return start, end, nil
}
