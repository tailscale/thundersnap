// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package vshdsession implements the guest-side server for a vshd session: it
// runs a command and bridges it to a client over the vshdproto TLV stream.
//
// It is the single source of session-serving logic shared by two callers:
//
//   - cmd/vshd, for sessions that run directly in the VM/host filesystem (no
//     container): vshd is the TLV endpoint and serves the session itself.
//   - cmd/ts ("session-serve"), for container sessions: vshd splices the raw
//     TLV bytes through to an inner `ts` that has already nsenter'd + chroot'd
//     into the container, and that inner `ts` serves the session here. Because
//     the PTY is opened from inside the container's mount namespace (after
//     chroot), the slave lands in the container's own devpts instance and so is
//     visible as /dev/pts/N inside the container.
//
// For a PTY session the command is started on a pty (creack/pty) whose size
// tracks FrameWinsize frames from the client; for a non-PTY session stdin is fed
// from FrameStdin frames and stdout/stderr are framed separately. In both cases
// the child's exit code is sent as a FrameExit frame before Serve returns.
package vshdsession

import (
	"io"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/tailscale/thundersnap/vshdproto"
)

// Logf is an optional logging hook (e.g. log.Printf). It may be nil.
type Logf func(format string, args ...any)

func (l Logf) logf(format string, args ...any) {
	if l != nil {
		l(format, args...)
	}
}

// Serve runs cmd, proxying it to the client over conn/reader using vshdproto TLV
// framing. wantPTY selects a pty session (FrameStdin/FrameWinsize -> pty, pty
// output -> FrameStdout) versus a pipe session (FrameStdin -> stdin, stdout and
// stderr framed separately). For PTY sessions, ptyOwnerUID is the uid that must
// own the slave before cmd starts; pass -1 to leave its ownership unchanged.
// postStart, when non-nil, is invoked with the started child's PID immediately
// after the command starts (used to apply cgroup limits in host mode). logf,
// when non-nil, receives diagnostic logs.
func Serve(conn io.Writer, reader io.Reader, cmd *exec.Cmd, wantPTY bool, ptyOwnerUID int, postStart func(pid int) error, logf Logf) {
	if wantPTY {
		servePTY(conn, reader, cmd, ptyOwnerUID, postStart, logf)
	} else {
		servePipe(conn, reader, cmd, postStart, logf)
	}
}

// servePTY starts cmd on a pty and bridges it to the TLV stream:
// FrameStdin -> pty, FrameWinsize -> pty.Setsize, pty output -> FrameStdout.
func servePTY(conn io.Writer, reader io.Reader, cmd *exec.Cmd, ptyOwnerUID int, postStart func(pid int) error, logf Logf) {
	// The client (the daemon's proxyVshdSessionGeneric) sends the initial
	// FrameWinsize as the FIRST frame of a PTY session, before any stdin. Read
	// it here and create the pty at that size with pty.StartWithSize, so the
	// child sees the correct terminal size from its very first ioctl. Without
	// this, pty.Start creates a 0x0 pty and a command that queries the size
	// immediately (e.g. `stty size`) races the later pty.Setsize -- on a 0x0
	// pty busybox stty errors ("stty: standard input: No such file or
	// directory") rather than reporting 0x0, which intermittently broke the
	// e2e winsize tests under load. If the first frame is stdin instead (a
	// caller that did not send a winsize first) we buffer it and replay it
	// after start; if the stream is already at EOF we just proceed.
	var initSize *pty.Winsize
	var leftoverStdin []byte
	if t, p, err := vshdproto.ReadFrame(reader); err == nil {
		switch t {
		case vshdproto.FrameWinsize:
			if ws, derr := vshdproto.DecodeWinsize(p); derr == nil {
				initSize = &pty.Winsize{Rows: ws.Rows, Cols: ws.Cols, X: ws.X, Y: ws.Y}
			}
		case vshdproto.FrameStdin:
			leftoverStdin = p
		default:
			logf.logf("servePTY: unexpected first frame type %d, ignoring", t)
		}
	}
	if initSize == nil {
		// Fall back to the traditional 24x80 default so the pty is never 0x0
		// (which makes some stty/tty operations error). A later FrameWinsize
		// from the client resizes via the loop below.
		initSize = &pty.Winsize{Rows: 24, Cols: 80}
	}

	ptmx, tty, err := pty.Open()
	if err == nil {
		if err = pty.Setsize(ptmx, initSize); err == nil && ptyOwnerUID >= 0 {
			// devpts creates the slave for the allocating (root) session-serve
			// process. Transfer only its owner, retaining the devpts-selected tty
			// group and mode, before a child such as `su - user` drops privilege.
			err = tty.Chown(ptyOwnerUID, -1)
		}
	}
	if err == nil {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
		if cmd.SysProcAttr == nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{}
		}
		cmd.SysProcAttr.Setsid = true
		cmd.SysProcAttr.Setctty = true
		err = cmd.Start()
	}
	if tty != nil {
		_ = tty.Close()
	}
	if err != nil {
		if ptmx != nil {
			_ = ptmx.Close()
		}
		logf.logf("failed to start pty: %v", err)
		vshdproto.WriteFrame(conn, vshdproto.FrameStderr, []byte("vshd: failed to start shell: "+err.Error()+"\n"))
		vshdproto.WriteFrame(conn, vshdproto.FrameExit, vshdproto.EncodeExit(1))
		return
	}
	defer ptmx.Close()
	if postStart != nil {
		if err := postStart(cmd.Process.Pid); err != nil {
			_ = killProcessGroup(cmd, syscall.SIGKILL)
			_ = cmd.Wait()
			logf.logf("post-start confinement failed: %v", err)
			vshdproto.WriteFrame(conn, vshdproto.FrameStderr, []byte("vshd: failed to confine session: "+err.Error()+"\n"))
			vshdproto.WriteFrame(conn, vshdproto.FrameExit, vshdproto.EncodeExit(1))
			return
		}
	}
	logf.logf("pty session started with PID %d (size %dx%d)", cmd.Process.Pid, initSize.Rows, initSize.Cols)

	// Replay any stdin that arrived as the first frame (when the caller did
	// not send a winsize first) before the goroutine drains the rest. Use a
	// write loop: io.Writer may short-write, and the goroutine below only reads
	// SUBSEQUENT frames, so bytes dropped by a short write here would be
	// silently lost.
	for len(leftoverStdin) > 0 {
		n, err := ptmx.Write(leftoverStdin)
		if err != nil {
			logf.logf("servePTY: replaying first stdin frame: %v", err)
			break
		}
		leftoverStdin = leftoverStdin[n:]
	}

	// Client -> child: decode TLV frames, route stdin to the pty and winsize to
	// the pty size. Runs until the client closes (EOF) or sends a malformed frame.
	disconnected := make(chan struct{})
	go func() {
		for {
			typ, payload, err := vshdproto.ReadFrame(reader)
			if err != nil {
				if err != io.EOF {
					logf.logf("read frame: %v", err)
				}
				// Client gone: hang up the terminal, exactly as a closed terminal
				// does. Closing the master reclaims the slave (the devpts entry is
				// freed, so the next session gets a fresh one) and the kernel
				// SIGHUPs the foreground process group; we also SIGHUP the session
				// leader's group directly to cover non-job-control children. A
				// process that ignores SIGHUP (nohup) survives, as on a Unix shell
				// — it is reparented to container-init and reaped later or at frame
				// close. We deliberately do NOT SIGKILL: that escalation is the
				// over-eager teardown that used to wedge frames (it murdered stage1
				// before it could reap stage2).
				_ = killProcessGroup(cmd, syscall.SIGHUP)
				_ = ptmx.Close()
				close(disconnected)
				return
			}
			switch typ {
			case vshdproto.FrameStdin:
				if _, werr := ptmx.Write(payload); werr != nil {
					return
				}
			case vshdproto.FrameWinsize:
				ws, derr := vshdproto.DecodeWinsize(payload)
				if derr != nil {
					logf.logf("bad winsize: %v", derr)
					continue
				}
				pty.Setsize(ptmx, &pty.Winsize{Rows: ws.Rows, Cols: ws.Cols, X: ws.X, Y: ws.Y})
			case vshdproto.FrameSignal:
				signalProcessGroup(cmd, payload, logf)
			}
		}
	}()

	// Child -> client: frame pty output as FrameStdout.
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rerr := ptmx.Read(buf)
			if n > 0 {
				if werr := vshdproto.WriteFrame(conn, vshdproto.FrameStdout, buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		close(done)
	}()

	<-done
	logf.logf("pty output stream ended; collecting exit code")
	// The output stream ended: either the shell exited (clean) or the terminal
	// was hung up above on disconnect. Wait for the child's exit code
	// indefinitely while it runs normally; only once we have hung up on
	// disconnect (disconnected closed) do we bound the wait — if it ignores
	// SIGHUP (nohup) it is orphaned, never killed.
	code := waitExitCodeOrOrphan(cmd, disconnected, 2*time.Second, logf)
	vshdproto.WriteFrame(conn, vshdproto.FrameExit, vshdproto.EncodeExit(code))
	logf.logf("pty session exited (code %d)", code)
}

// servePipe runs cmd without a pty, feeding FrameStdin frames to the child's
// stdin and framing its stdout/stderr separately (FrameStdout/FrameStderr), then
// sending FrameExit.
func servePipe(conn io.Writer, reader io.Reader, cmd *exec.Cmd, postStart func(pid int) error, logf Logf) {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		logf.logf("stdin pipe: %v", err)
		vshdproto.WriteFrame(conn, vshdproto.FrameStderr, []byte("vshd: "+err.Error()+"\n"))
		vshdproto.WriteFrame(conn, vshdproto.FrameExit, vshdproto.EncodeExit(1))
		return
	}
	// stdout and stderr are framed onto the same connection from independent
	// goroutines; a shared mutex keeps each frame's header+payload contiguous.
	var writeMu sync.Mutex
	cmd.Stdout = &frameWriter{conn: conn, typ: vshdproto.FrameStdout, mu: &writeMu}
	cmd.Stderr = &frameWriter{conn: conn, typ: vshdproto.FrameStderr, mu: &writeMu}

	// Put the child in a fresh Unix session, matching PTY sessions and making
	// it the session/process-group leader. Signals and disconnect cleanup can
	// then target the whole ordinary job with kill(-pgid).
	ensureSession(cmd)

	if err := cmd.Start(); err != nil {
		logf.logf("start command: %v", err)
		vshdproto.WriteFrame(conn, vshdproto.FrameStderr, []byte("vshd: "+err.Error()+"\n"))
		vshdproto.WriteFrame(conn, vshdproto.FrameExit, vshdproto.EncodeExit(1))
		return
	}
	if postStart != nil {
		if err := postStart(cmd.Process.Pid); err != nil {
			_ = killProcessGroup(cmd, syscall.SIGKILL)
			_ = cmd.Wait()
			logf.logf("post-start confinement failed: %v", err)
			vshdproto.WriteFrame(conn, vshdproto.FrameStderr, []byte("vshd: failed to confine session: "+err.Error()+"\n"))
			vshdproto.WriteFrame(conn, vshdproto.FrameExit, vshdproto.EncodeExit(1))
			return
		}
	}
	logf.logf("command started with PID %d", cmd.Process.Pid)

	// Client -> child stdin: decode FrameStdin frames. Other frame types (e.g.
	// stray winsize) are ignored in pipe mode. Close stdin on EOF or when
	// we receive an empty FrameStdin (the daemon's EOF marker).
	//
	// An empty FrameStdin is a normal stdin EOF (the daemon sends it as soon as
	// its own stdin ends for an exec session) and must NOT signal the child. A
	// read error (client disconnected) sends SIGHUP to the session leader's group
	// (the terminal-hangup signal; pipe mode has no tty to close, so this is the
	// analog of a real terminal hangup) and marks the session disconnected so the
	// main wait can bound+orphan a SIGHUP-ignoring (nohup) child.
	disconnected := make(chan struct{})
	go func() {
		stdinClosed := false
		defer func() {
			if !stdinClosed {
				stdin.Close()
			}
		}()
		for {
			typ, payload, err := vshdproto.ReadFrame(reader)
			if err != nil {
				// Client gone: send SIGHUP to the session leader's group (the
				// terminal-hangup signal; pipe mode has no tty to close, so
				// this is the analog of a real terminal hangup). A process
				// that ignores SIGHUP (nohup) survives, as on a Unix shell.
				_ = killProcessGroup(cmd, syscall.SIGHUP)
				close(disconnected)
				return
			}
			switch typ {
			case vshdproto.FrameStdin:
				// Empty FrameStdin is the EOF marker from the daemon: close the
				// child's stdin (a normal stdin EOF, not a kill) but STAY ALIVE
				// in this loop so a *later* client disconnect still triggers the
				// SIGHUP above. (autorun/exec sessions send this marker at start
				// and then keep running for the session's lifetime; without
				// staying alive here, nothing would SIGHUP them on teardown.)
				if len(payload) == 0 {
					if !stdinClosed {
						stdin.Close()
						stdinClosed = true
					}
					continue
				}
				if !stdinClosed {
					if _, werr := stdin.Write(payload); werr != nil {
						return
					}
				}
			case vshdproto.FrameSignal:
				signalProcessGroup(cmd, payload, logf)
			}
		}
	}()

	// Wait for the child's exit code indefinitely while it runs normally;
	// only once the client has disconnected (and we have sent SIGHUP) do we
	// bound the wait — a child that ignores SIGHUP (nohup) is orphaned, never
	// killed. This is the terminal model: a nohup'd job survives the hangup.
	code := waitExitCodeOrOrphan(cmd, disconnected, 2*time.Second, logf)
	vshdproto.WriteFrame(conn, vshdproto.FrameExit, vshdproto.EncodeExit(code))
	logf.logf("command exited (code %d)", code)
}

// ensureSession starts cmd as a fresh session and process-group leader, just
// like pty.Start does for terminal sessions. This shared vshdsession path is
// used by MCP, SSH container sessions, and direct VM/host sessions.
func ensureSession(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
}

// killProcessGroup sends sig to every process in cmd's process group. cmd must
// lead a fresh session/process group (see ensureSession) so that
// -cmd.Process.Pid denotes the group. Signalling an already-dead group is
// harmless (the kernel returns ESRCH, which we ignore).
func killProcessGroup(cmd *exec.Cmd, sig syscall.Signal) error {
	if cmd.Process == nil {
		return nil
	}
	return syscall.Kill(-cmd.Process.Pid, sig)
}

func signalProcessGroup(cmd *exec.Cmd, payload []byte, logf Logf) {
	n, err := vshdproto.DecodeSignal(payload)
	if err != nil || n <= 0 {
		logf.logf("bad signal frame: %v", err)
		return
	}
	if err := killProcessGroup(cmd, syscall.Signal(n)); err != nil {
		logf.logf("signal process group %d with %d: %v", cmd.Process.Pid, n, err)
	}
}

// waitExitCodeOrOrphan waits for cmd and returns its exit code (see waitExitCode).
// It waits indefinitely while the child runs normally. Only once `disconnected`
// is closed (the client has gone and we have sent the terminal-hangup
// SIGHUP / closed the pty) does it bound the wait: if the child exits from
// the hangup within grace, its real code is returned; if it ignores SIGHUP
// (nohup) it is orphaned — left running (reaped by container-init / at frame
// close) — and 1 (lost/disconnected) is returned. This matches a real
// terminal: a nohup'd job survives the hangup; the session itself ends.
func waitExitCodeOrOrphan(cmd *exec.Cmd, disconnected <-chan struct{}, grace time.Duration, logf Logf) int32 {
	codeCh := make(chan int32, 1)
	go func() { codeCh <- waitExitCode(cmd) }()
	select {
	case code := <-codeCh:
		return code
	case <-disconnected:
		select {
		case code := <-codeCh:
			return code
		case <-time.After(grace):
			logf.logf("child did not exit after hangup; orphaning (process keeps running, reaped by container-init / at frame close)")
			return 1 // lost/disconnected
		}
	}
}

// waitExitCode waits for cmd and returns its exit code (0 on success, 128+signal
// for a signalled child, the process exit status on a normal non-zero exit, or 1
// for other failures).
func waitExitCode(cmd *exec.Cmd) int32 {
	err := cmd.Wait()
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok {
			if ws.Signaled() {
				return int32(128 + int(ws.Signal()))
			}
			return int32(ws.ExitStatus())
		}
		return int32(ee.ExitCode())
	}
	return 1
}

// frameWriter wraps a connection so that each Write is emitted as one vshdproto
// frame of a fixed type. Used to frame a child's stdout/stderr in pipe mode.
type frameWriter struct {
	conn io.Writer
	typ  uint8
	mu   *sync.Mutex // optional; serialises frames sharing one conn
}

func (fw *frameWriter) Write(p []byte) (int, error) {
	if fw.mu != nil {
		fw.mu.Lock()
		defer fw.mu.Unlock()
	}
	if err := vshdproto.WriteFrame(fw.conn, fw.typ, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
