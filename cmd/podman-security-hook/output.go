//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// System calls missing from the syscall package; the numbers are the same on amd64 and arm64.
const (
	sysPidfdOpen  = 434
	sysPidfdGetfd = 438
)

// openCallerOutput opens the stderr of the podman process that runs the hook, because podman
// doesn't show a hook's own stderr. Unlike /dev/tty, it also reaches scripts and coding
// agents, which have no terminal. /dev/tty is the fallback.
func openCallerOutput() (io.WriteCloser, error) {
	pid := os.Getppid()
	link := fmt.Sprintf("/proc/%d/fd/2", pid)
	if parent, err := os.Readlink(link); err == nil {
		if own, err := os.Readlink("/proc/self/fd/2"); err == nil && own == parent {
			return nil, errors.New("the hook's stderr is already the caller's")
		}
	}
	if f, err := dupFd(pid, 2); err == nil {
		return forTerminal(f), nil
	}
	// Not permitted (for example ptrace restrictions): reopen it. Not for a regular file:
	// that would write at its own offset, over podman's output.
	if st, err := os.Stat(link); err == nil && !st.Mode().IsRegular() {
		if f, err := os.OpenFile(link, os.O_WRONLY|syscall.O_NOCTTY, 0); err == nil {
			return forTerminal(f), nil
		}
	}
	f, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	return forTerminal(f), nil
}

// dupFd duplicates a file descriptor of another process, sharing its file offset.
func dupFd(pid, fd int) (*os.File, error) {
	pidfd, _, errno := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	defer syscall.Close(int(pidfd))
	dup, _, errno := syscall.Syscall(sysPidfdGetfd, pidfd, uintptr(fd), 0)
	if errno != 0 {
		return nil, errno
	}
	return os.NewFile(dup, "caller stderr"), nil
}

// forTerminal ends lines with \r\n on a terminal, which podman may have put in raw mode.
func forTerminal(f *os.File) io.WriteCloser {
	if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		return crlfWriter{f}
	}
	return f
}

type crlfWriter struct{ *os.File }

func (w crlfWriter) Write(b []byte) (int, error) {
	if _, err := w.File.Write(bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))); err != nil {
		return 0, err
	}
	return len(b), nil
}
