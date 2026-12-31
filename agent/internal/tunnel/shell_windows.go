//go:build windows

package tunnel

import (
	"context"
	"io"
	"os/exec"
)

type windowsShell struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
}

func (s *windowsShell) Read(p []byte) (int, error)  { return s.stdout.Read(p) }
func (s *windowsShell) Write(p []byte) (int, error) { return s.stdin.Write(p) }
func (s *windowsShell) Resize(int, int) error       { return nil }
func (s *windowsShell) Wait() error                 { return s.cmd.Wait() }
func (s *windowsShell) Close() error {
	_ = s.stdin.Close()
	_ = s.stdout.Close()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	return nil
}

func startPlatformShell(ctx context.Context, cols, rows int) (shellSession, error) {
	var cmd *exec.Cmd
	if ps, err := exec.LookPath("powershell.exe"); err == nil {
		cmd = exec.CommandContext(ctx, ps, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "-")
	} else {
		cmd = exec.CommandContext(ctx, "cmd.exe")
	}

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

	return &windowsShell{cmd: cmd, stdin: stdin, stdout: pr}, nil
}
