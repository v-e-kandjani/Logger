//go:build darwin

package tunnel

import (
	"context"
	"io"
	"os"
	"os/exec"
)

type darwinShell struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
}

func (s *darwinShell) Read(p []byte) (int, error)  { return s.stdout.Read(p) }
func (s *darwinShell) Write(p []byte) (int, error) { return s.stdin.Write(p) }
func (s *darwinShell) Resize(int, int) error       { return nil }
func (s *darwinShell) Wait() error                 { return s.cmd.Wait() }
func (s *darwinShell) Close() error {
	_ = s.stdin.Close()
	_ = s.stdout.Close()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	return nil
}

func startPlatformShell(ctx context.Context, cols, rows int) (shellSession, error) {
	shPath := "/bin/zsh"
	if _, err := os.Stat(shPath); err != nil {
		shPath = "/bin/bash"
		if _, err := os.Stat(shPath); err != nil {
			shPath = "/bin/sh"
		}
	}

	var cmd *exec.Cmd
	if scriptBin, err := exec.LookPath("script"); err == nil {
		// macOS `script -q /dev/null <shell>` allocates a real PTY without CGo
		cmd = exec.CommandContext(ctx, scriptBin, "-q", "/dev/null", shPath)
	} else {
		cmd = exec.CommandContext(ctx, shPath, "-i")
	}

	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	go func() {
		_ = cmd.Wait()
		_ = pw.Close()
	}()

	return &darwinShell{cmd: cmd, stdin: stdin, stdout: pr}, nil
}
