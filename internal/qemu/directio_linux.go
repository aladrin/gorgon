//go:build linux

package qemu

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func supportsDirectIO(dir string) bool {
	probe := filepath.Join(dir, fmt.Sprintf(".gorgon-odirect-%d", os.Getpid()))
	fd, err := syscall.Open(probe, syscall.O_CREAT|syscall.O_RDWR|syscall.O_DIRECT, 0o600)
	if err != nil {
		return false
	}
	_ = syscall.Close(fd)
	_ = os.Remove(probe)
	return true
}
