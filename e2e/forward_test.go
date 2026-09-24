// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// startForwardDaemon starts thundersnapd in test mode with --test-forward-listen.
// It mirrors startDaemon/startDaemonWithHTTP but adds the forward listener flag
// and --forward-max-conns, and returns once the daemon's SSH listener (which is
// served after the forward listener has been created) is ready.
func startForwardDaemon(t *testing.T, env *testEnv, forwardAddr string, maxConns int) *daemonInstance {
	t.Helper()

	sshPort, err := getFreePort()
	if err != nil {
		t.Fatalf("find free ssh port: %v", err)
	}
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)

	stateDir := filepath.Join(env.root, "state")
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatalf("mkdir state dir: %v", err)
	}

	vshdBinary := env.requireBinary("vshd")
	if err := copyFile(vshdBinary, filepath.Join(env.libexecDir, "vshd")); err != nil {
		t.Fatalf("copy vshd to libexec: %v", err)
	}

	policyPath := filepath.Join(env.root, "policy.json")
	policyContent := `{
		"grants": [
			{
				"principals": ["*"],
				"cap": {
					"role": "developer",
					"isolation": "container",
					"maxFrames": 10
				}
			}
		]
	}`
	if err := os.WriteFile(policyPath, []byte(policyContent), 0644); err != nil {
		t.Fatalf("write policy file: %v", err)
	}

	daemonArgs := []string{
		"--test-listen=" + sshAddr,
		"--test-forward-listen=" + forwardAddr,
		"--forward-max-conns=" + fmt.Sprint(maxConns),
		"--test-user=" + testUser,
		"--data-dir=" + env.root,
		"--state-dir=" + stateDir,
		"--libexec-dir=" + env.libexecDir,
		"--policy=" + policyPath,
	}
	if dir := vmDir(); dir != "" {
		if abs, err := filepath.Abs(dir); err == nil {
			daemonArgs = append(daemonArgs, "--vm-dir="+abs)
		}
	}

	cmd := exec.Command(env.daemonBinary, daemonArgs...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	cmd.Dir = env.root
	cmd.Env = envWithOverride(os.Environ(), "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin")

	t.Logf("Starting forward daemon (SSH %s, forward %s): %s %v", sshAddr, forwardAddr, cmd.Path, cmd.Args[1:])
	if err := cmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}

	d := &daemonInstance{t: t, cmd: cmd, addr: sshAddr}
	t.Cleanup(func() { d.Stop() })
	if err := d.waitReady(10 * time.Second); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatalf("daemon not ready: %v", err)
	}
	return d
}

// echoUntilClose accepts connections, reads each to EOF, writes the bytes back,
// and closes. It gives the proxy a clean bidirectional + half-close path.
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

// TestLocalhostForward drives the thundersnapd localhost forwarder end-to-end
// via --test-forward-listen. Because test mode has no tailnet address, the
// "tailnet side" is modeled by binding the forward listener to a second
// loopback address (127.0.0.2) while the backend binds plain localhost
// (127.0.0.1) on the same port — exactly the address-vs-address distinction
// (tailnet IP vs. loopback) that production forwarding relies on, and the same
// dialLoopback/proxyTCP code the real tsnet fallback handler runs.
func TestLocalhostForward(t *testing.T) {
	t.Run("ForwardsToLoopback", func(t *testing.T) {
		env := newTestEnv(t)

		port, err := getFreePort()
		if err != nil {
			t.Fatalf("find free port: %v", err)
		}
		backendAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
		forwardAddr := net.JoinHostPort("127.0.0.2", fmt.Sprint(port))

		backendLn, err := net.Listen("tcp", backendAddr)
		if err != nil {
			t.Fatalf("listen backend: %v", err)
		}
		defer backendLn.Close()
		go echoUntilClose(backendLn)

		startForwardDaemon(t, env, forwardAddr, 0)

		client, err := net.Dial("tcp", forwardAddr)
		if err != nil {
			t.Fatalf("dial forward: %v", err)
		}
		const want = "thundersnap forward e2e"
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
	})

	t.Run("RefusesWhenNoBackend", func(t *testing.T) {
		env := newTestEnv(t)

		port, err := getFreePort()
		if err != nil {
			t.Fatalf("find free port: %v", err)
		}
		// Nothing is listening on 127.0.0.1:port, so the daemon's loopback
		// dial fails and it closes the accepted connection.
		forwardAddr := net.JoinHostPort("127.0.0.2", fmt.Sprint(port))

		startForwardDaemon(t, env, forwardAddr, 0)

		client, err := net.Dial("tcp", forwardAddr)
		if err != nil {
			t.Fatalf("dial forward (listener accepts before the loopback dial): %v", err)
		}
		defer client.Close()

		// In test mode the daemon accepts then closes (there is no tailnet TCP
		// stack to send a SYN-time RST through), so the client sees an
		// immediate EOF instead of "connection refused". The production path
		// reflects the same loopback dial failure as a genuine RST; this test
		// verifies the daemon closes rather than hangs or forwards.
		client.SetReadDeadline(time.Now().Add(5 * time.Second))
		var buf [1]byte
		n, err := client.Read(buf[:])
		if n != 0 || err != io.EOF {
			t.Fatalf("expected immediate EOF on refused forward, got n=%d err=%v", n, err)
		}
	})
}
