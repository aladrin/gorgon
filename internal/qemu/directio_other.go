//go:build !linux

package qemu

func supportsDirectIO(_ string) bool {
	return false
}
