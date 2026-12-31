//go:build linux

package tunnel

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	linuxTIOCSWINSZ = 0x5414
	linuxTIOCGPTN   = 0x80045430
	linuxTIOCSPTLCK = 0x40045431
)

type linuxWinsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

type linuxPTYShell struct {
	ptmx *os.File
	cmd  *exec.Cmd
}

func (s *linuxPTYShell) Read(p []byte) (int, error)  { return s.ptmx.Read(p) }
func (s *linuxPTYShell) Write(p []byte) (int, error) { return s.ptmx.Write(p) }

func (s *linuxPTYShell) Resize(cols, rows int) error {
	ws := &linuxWinsize{
		Row: uint16(rows),
		Col: uint16(cols),
	}
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		s.ptmx.Fd(),
		uintptr(linuxTIOCSWINSZ),
		uintptr(unsafe.Pointer(ws)),
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func (s *linuxPTYShell) Close() error {
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	if s.ptmx != nil {
		return s.ptmx.Close()
	}
	return nil
}

func (s *linuxPTYShell) Wait() error {
	if s.cmd != nil {
		return s.cmd.Wait()
	}
	return nil
}

func pickUnixShell() string {
	for _, sh := range []string{"/bin/bash", "/bin/zsh", "/bin/sh"} {
		if _, err := os.Stat(sh); err == nil {
			return sh
		}
	}
	return "/bin/sh"
}

func startPlatformShell(ctx context.Context, cols, rows int) (shellSession, error) {
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 32
	}

	if ptySh, err := startLinuxPTY(ctx, cols, rows); err == nil {
		return ptySh, nil
	}
	// Fallback to piped interactive shell if /dev/ptmx is unavailable (e.g., restricted container)
	return startPipedUnixShell(ctx)
}

func startLinuxPTY(ctx context.Context, cols, rows int) (shellSession, error) {
	ptmxFd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	ptmx := os.NewFile(uintptr(ptmxFd), "/dev/ptmx")

	// Unlock slave PTY
	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(ptmxFd), uintptr(linuxTIOCSPTLCK), uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = ptmx.Close()
		return nil, errno
	}
	var ptsNum uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(ptmxFd), uintptr(linuxTIOCGPTN), uintptr(unsafe.Pointer(&ptsNum))); errno != 0 {
		_ = ptmx.Close()
		return nil, errno
	}

	ptsPath := fmt.Sprintf("/dev/pts/%d", ptsNum)
	pts, err := os.OpenFile(ptsPath, os.O_RDWR, 0)
	if err != nil {
		_ = ptmx.Close()
		return nil, err
	}

	shPath := pickUnixShell()
	cmd := exec.CommandContext(ctx, shPath, "-l")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	cmd.Stdin = pts
	cmd.Stdout = pts
	cmd.Stderr = pts
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}

	if err := cmd.Start(); err != nil {
		_ = pts.Close()
		_ = ptmx.Close()
		return nil, err
	}
	_ = pts.Close()

	sh := &linuxPTYShell{ptmx: ptmx, cmd: cmd}
	_ = sh.Resize(cols, rows)
	return sh, nil
}

type pipedShell struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
}

func (s *pipedShell) Read(p []byte) (int, error)  { return s.stdout.Read(p) }
func (s *pipedShell) Write(p []byte) (int, error) { return s.stdin.Write(p) }
func (s *pipedShell) Resize(int, int) error       { return nil }
func (s *pipedShell) Wait() error                 { return s.cmd.Wait() }
func (s *pipedShell) Close() error {
	_ = s.stdin.Close()
	_ = s.stdout.Close()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
	}
	return nil
}

func startPipedUnixShell(ctx context.Context) (shellSession, error) {
	shPath := pickUnixShell()
	cmd := exec.CommandContext(ctx, shPath, "-i")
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
	return &pipedShell{cmd: cmd, stdin: stdin, stdout: pr}, nil
}
