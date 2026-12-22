package qemu

import (
	"os"
	"os/exec"
	"runtime"
)

// FirmwarePair locates a read-only UEFI CODE image and a template VARS NVRAM image.
type FirmwarePair struct {
	CodePath string `json:"code_path"`
	VarsPath string `json:"vars_path"`
}

// HostReport summarizes host QEMU, accelerator, UEFI firmware, and helper tool readiness.
type HostReport struct {
	HostOS       string                  `json:"host_os"`
	HostArch     string                  `json:"host_arch"`
	NativeAccel  string                  `json:"native_accel"`
	KVMDevice    string                  `json:"kvm_device,omitempty"`
	KVMAccess    bool                    `json:"kvm_access"`
	Binaries     map[string]string       `json:"binaries"`
	UEFIFirmware map[string]FirmwarePair `json:"uefi_firmware"`
	Ready        bool                    `json:"ready"`
	Warnings     []string                `json:"warnings,omitempty"`
}

var uefiCandidates = map[string][]FirmwarePair{
	"arm64": {
		{CodePath: "/usr/share/AAVMF/AAVMF_CODE.fd", VarsPath: "/usr/share/AAVMF/AAVMF_VARS.fd"},
		{CodePath: "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd", VarsPath: ""},
		{CodePath: "/opt/homebrew/share/qemu/edk2-aarch64-code.fd", VarsPath: "/opt/homebrew/share/qemu/edk2-arm-vars.fd"},
		{CodePath: "/usr/local/share/qemu/edk2-aarch64-code.fd", VarsPath: "/usr/local/share/qemu/edk2-arm-vars.fd"},
	},
	"amd64": {
		{CodePath: "/usr/share/OVMF/OVMF_CODE_4M.fd", VarsPath: "/usr/share/OVMF/OVMF_VARS_4M.fd"},
		{CodePath: "/usr/share/OVMF/OVMF_CODE.fd", VarsPath: "/usr/share/OVMF/OVMF_VARS.fd"},
		{CodePath: "/opt/homebrew/share/qemu/edk2-x86_64-code.fd", VarsPath: "/opt/homebrew/share/qemu/edk2-i386-vars.fd"},
		{CodePath: "/usr/local/share/qemu/edk2-x86_64-code.fd", VarsPath: "/usr/local/share/qemu/edk2-i386-vars.fd"},
	},
}

// InspectHost probes installed QEMU binaries, hardware accelerators, UEFI firmware, and OpenSSH helpers.
func InspectHost() HostReport {
	rep := HostReport{
		HostOS:       runtime.GOOS,
		HostArch:     runtime.GOARCH,
		NativeAccel:  "tcg",
		Binaries:     make(map[string]string),
		UEFIFirmware: make(map[string]FirmwarePair),
	}

	switch runtime.GOOS {
	case "linux":
		rep.KVMDevice = "/dev/kvm"
		if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
			_ = f.Close()
			rep.KVMAccess = true
			rep.NativeAccel = "kvm"
		} else {
			rep.Warnings = append(rep.Warnings, "/dev/kvm not accessible for read/write (falling back to TCG unless user is in kvm group)")
		}
	case "darwin":
		rep.NativeAccel = "hvf"
	case "netbsd":
		if f, err := os.OpenFile("/dev/nvmm", os.O_RDWR, 0); err == nil {
			_ = f.Close()
			rep.NativeAccel = "nvmm"
		}
	}

	wantedBins := []string{
		"qemu-system-x86_64",
		"qemu-system-aarch64",
		"qemu-img",
		"ssh",
		"ssh-keygen",
		"rsync",
	}
	for _, b := range wantedBins {
		if p, err := exec.LookPath(b); err == nil {
			rep.Binaries[b] = p
		}
	}

	for arch, list := range uefiCandidates {
		for _, cand := range list {
			if fileExists(cand.CodePath) && (cand.VarsPath == "" || fileExists(cand.VarsPath)) {
				rep.UEFIFirmware[arch] = cand
				break
			}
		}
	}

	_, hasX86 := rep.Binaries["qemu-system-x86_64"]
	_, hasARM := rep.Binaries["qemu-system-aarch64"]
	_, hasImg := rep.Binaries["qemu-img"]
	_, hasSSH := rep.Binaries["ssh"]
	_, hasKeygen := rep.Binaries["ssh-keygen"]

	rep.Ready = (hasX86 || hasARM) && hasImg && hasSSH && hasKeygen
	if !hasImg {
		rep.Warnings = append(rep.Warnings, "missing required binary: qemu-img")
	}
	if !hasSSH || !hasKeygen {
		rep.Warnings = append(rep.Warnings, "missing required OpenSSH client binaries: ssh / ssh-keygen")
	}
	return rep
}

// ResolveAccelAndCPU chooses the QEMU `-accel`, `-machine`, and `-cpu` values for guestArch on this host.
func ResolveAccelAndCPU(guestArch, requestedCPU string, host HostReport) (qemuBin, machineType, accel, cpuModel string) {
	switch guestArch {
	case "arm64":
		qemuBin = "qemu-system-aarch64"
		machineType = "virt"
		if host.HostArch == "arm64" && host.NativeAccel != "tcg" {
			accel = host.NativeAccel
			cpuModel = "host"
		} else {
			accel = "tcg"
			cpuModel = "cortex-a72"
		}
	default:
		qemuBin = "qemu-system-x86_64"
		machineType = "q35"
		if host.HostArch == "amd64" && host.NativeAccel != "tcg" {
			accel = host.NativeAccel
			cpuModel = "host"
		} else {
			accel = "tcg"
			cpuModel = "max"
		}
	}
	if override := os.Getenv("GORGON_QEMU_BIN_" + guestArch); override != "" {
		qemuBin = override
	} else if override := os.Getenv("GORGON_QEMU_BIN"); override != "" {
		qemuBin = override
	}
	if requestedCPU != "" {
		cpuModel = requestedCPU
	}
	return qemuBin, machineType, accel, cpuModel
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}
