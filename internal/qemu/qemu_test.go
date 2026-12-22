package qemu

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aladrin/gorgon/internal/config"
)

func TestBuildLinuxSeedAndOpenBSDNetworkScript(t *testing.T) {
	t.Parallel()

	tBool := true
	spec := config.MachineSpec{
		Hostname: "linux-el9-01",
		SSH: &config.SSHConfig{
			Username:      "vagrant",
			InsertKey:     &tBool,
			AuthorizeRoot: &tBool,
		},
		NICs: []config.NICSpec{
			{
				Network: "lab-lan",
				IP:      "10.240.101.10/24",
				MAC:     "52:54:00:aa:bb:cc",
				MTU:     9000,
			},
		},
	}

	seed := BuildLinuxSeed("linux-el9-01", spec, "52:54:00:00:00:99", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest gorgon")
	if !strings.Contains(seed.UserData, "sudo: ALL=(ALL) NOPASSWD:ALL") || !strings.Contains(seed.UserData, "name: root") {
		t.Fatalf("unexpected Linux user-data:\n%s", seed.UserData)
	}
	if !strings.Contains(seed.NetworkConfig, "mtu: 9000") || !strings.Contains(seed.NetworkConfig, "10.240.101.10/24") {
		t.Fatalf("unexpected Linux network-config:\n%s", seed.NetworkConfig)
	}

	fbsdSeed := BuildNoCloudSeed("freebsd", "fbsd145", spec, "52:54:00:00:00:99", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest gorgon")
	for _, want := range []string{
		"groups: wheel",
		"shell: /bin/sh",
		"firstboot_freebsd_update_enable=\"NO\"",
		"/etc/pam.d/su",
		"pam_group.so no_warn group=wheel root_only ruser",
		"PermitRootLogin prohibit-password",
	} {
		if !strings.Contains(fbsdSeed.UserData, want) {
			t.Fatalf("FreeBSD nuageinit user-data missing %q:\n%s", want, fbsdSeed.UserData)
		}
	}
	if strings.Contains(fbsdSeed.UserData, "/etc/sudoers.d/") || strings.Contains(fbsdSeed.UserData, "/bin/bash") {
		t.Fatalf("FreeBSD nuageinit user-data contains Linux-only paths:\n%s", fbsdSeed.UserData)
	}
	if strings.Contains(fbsdSeed.NetworkConfig, "set-name:") {
		t.Fatalf("FreeBSD network-config should preserve vtnet interface names:\n%s", fbsdSeed.NetworkConfig)
	}

	obsdScript := BuildOpenBSDNetworkScript(spec)
	if !strings.Contains(obsdScript, "/etc/hostname.vio1") || !strings.Contains(obsdScript, "mtu 9000") {
		t.Fatalf("unexpected OpenBSD network script:\n%s", obsdScript)
	}

	tmp := t.TempDir()
	sandboxed := strings.ReplaceAll(obsdScript, "/etc/myname", filepath.Join(tmp, "myname"))
	sandboxed = strings.ReplaceAll(sandboxed, "/etc/hostname.", filepath.Join(tmp, "hostname."))
	sandboxed = strings.ReplaceAll(sandboxed, "\nhostname ", "\ntrue ")
	sandboxed = strings.ReplaceAll(sandboxed, "sh /etc/netstart ", "true ")
	if out, err := exec.Command("/bin/sh", "-c", sandboxed).CombinedOutput(); err != nil {
		t.Fatalf("sandboxed OpenBSD network script failed: %v (%s)", err, string(out))
	}
	gotHN, err := os.ReadFile(filepath.Join(tmp, "hostname.vio1"))
	if err != nil {
		t.Fatalf("ReadFile(hostname.vio1): %v", err)
	}
	wantHN := "mtu 9000\ninet 10.240.101.10/24\nup\n"
	if string(gotHN) != wantHN {
		t.Fatalf("hostname.vio1 mismatch:\ngot:  %q\nwant: %q", string(gotHN), wantHN)
	}

	fakeHost := HostReport{HostOS: "linux", HostArch: "amd64", NativeAccel: "kvm"}
	qBin, mach, accel, cpu := ResolveAccelAndCPU("amd64", "", fakeHost)
	if qBin != "qemu-system-x86_64" || mach != "q35" || accel != "kvm" || cpu != "host" {
		t.Fatalf("unexpected native amd64 resolution: %s %s %s %s", qBin, mach, accel, cpu)
	}
	qBinArm, machArm, accelArm, cpuArm := ResolveAccelAndCPU("arm64", "", fakeHost)
	if qBinArm != "qemu-system-aarch64" || machArm != "virt" || accelArm != "tcg" || cpuArm != "cortex-a72" {
		t.Fatalf("unexpected cross arm64 resolution: %s %s %s %s", qBinArm, machArm, accelArm, cpuArm)
	}
}
