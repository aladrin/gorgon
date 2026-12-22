package qemu

import (
	"fmt"
	"strings"

	"github.com/aladrin/gorgon/internal/box"
	"github.com/aladrin/gorgon/internal/config"
)

// ResolveMachineHardware merges gorgon.yaml machine settings with cached box metadata defaults.
func ResolveMachineHardware(
	spec config.MachineSpec,
	boxMeta *box.Metadata,
	defaultMachine string,
) (diskBus, machineType, mgmtNICModel, serialMode string, sshWait bool) {
	diskBus = strings.ToLower(strings.TrimSpace(spec.DiskBus))
	if diskBus == "" || diskBus == "auto" {
		if boxMeta != nil && strings.TrimSpace(boxMeta.DiskBus) != "" {
			diskBus = strings.ToLower(strings.TrimSpace(boxMeta.DiskBus))
		} else {
			diskBus = "virtio"
		}
	}

	machineType = strings.ToLower(strings.TrimSpace(spec.MachineType))
	if machineType == "" || machineType == "auto" {
		if boxMeta != nil && strings.TrimSpace(boxMeta.MachineType) != "" {
			machineType = strings.ToLower(strings.TrimSpace(boxMeta.MachineType))
		} else if boxMeta != nil && spec.Arch != "arm64" &&
			(boxMeta.OSFamily == "plan9" || boxMeta.OSFamily == "illumos" || boxMeta.OSFamily == "solaris") {
			machineType = "pc"
		} else {
			machineType = defaultMachine
		}
	}

	mgmtNICModel = strings.ToLower(strings.TrimSpace(spec.MgmtNICModel))
	if mgmtNICModel == "" || mgmtNICModel == "auto" {
		if boxMeta != nil && strings.TrimSpace(boxMeta.NICModel) != "" {
			mgmtNICModel = strings.ToLower(strings.TrimSpace(boxMeta.NICModel))
		} else {
			mgmtNICModel = "virtio-net-pci"
		}
	}

	serialMode = strings.ToLower(strings.TrimSpace(spec.SerialMode))
	if serialMode == "" || serialMode == "auto" {
		if boxMeta != nil && boxMeta.OSFamily == "plan9" {
			serialMode = "socket"
		} else {
			serialMode = "file"
		}
	}

	sshWait = true
	if spec.SSH != nil && spec.SSH.Wait != nil {
		sshWait = *spec.SSH.Wait
	} else if boxMeta != nil && boxMeta.OSFamily == "plan9" {
		sshWait = false
	}

	return normalizeDiskBus(diskBus), machineType, mgmtNICModel, serialMode, sshWait
}

func normalizeDiskBus(bus string) string {
	switch strings.ToLower(strings.TrimSpace(bus)) {
	case "", "auto", "virtio":
		return "virtio"
	case "lsi":
		return "lsi"
	case "scsi":
		return "scsi"
	case "sata", "ide":
		return "sata"
	case "nvme":
		return "nvme"
	default:
		return "virtio"
	}
}

// BuildStorageArgs constructs QEMU -drive and -device flags for the root CoW overlay, extra scratch disks,
// and optional NoCloud cidata.iso across virtio-blk, LSI53C895A SCSI, VirtIO-SCSI, ICH9-AHCI SATA, and NVMe buses.
func BuildStorageArgs(
	rootDiskPath string,
	rootBus string,
	cacheOpt string,
	extraSpecs []config.DiskSpec,
	extraPaths map[string]string,
	seedISO string,
) []string {
	var args []string
	lsiCount := 0
	vscsiCount := 0
	sataCount := 0

	attachDevice := func(bus, driveID, serial string, bootable bool) {
		bootSuffix := ""
		if bootable {
			bootSuffix = ",bootindex=1"
		}
		switch normalizeDiskBus(bus) {
		case "lsi":
			ctrlIdx := lsiCount / 7
			targetID := lsiCount % 7
			if targetID == 0 {
				args = append(args, "-device", fmt.Sprintf("lsi53c895a,id=lsi%d", ctrlIdx))
			}
			args = append(args, "-device", fmt.Sprintf("scsi-hd,bus=lsi%d.0,scsi-id=%d,drive=%s%s",
				ctrlIdx, targetID, driveID, bootSuffix))
			lsiCount++

		case "scsi":
			if vscsiCount == 0 {
				args = append(args, "-device", "virtio-scsi-pci,id=vscsi0")
			}
			args = append(args, "-device", fmt.Sprintf("scsi-hd,bus=vscsi0.0,channel=0,scsi-id=%d,lun=0,drive=%s%s",
				vscsiCount, driveID, bootSuffix))
			vscsiCount++

		case "sata":
			ctrlIdx := sataCount / 6
			portIdx := sataCount % 6
			if portIdx == 0 {
				args = append(args, "-device", fmt.Sprintf("ich9-ahci,id=sata%d", ctrlIdx))
			}
			args = append(args, "-device", fmt.Sprintf("ide-hd,bus=sata%d.%d,drive=%s%s",
				ctrlIdx, portIdx, driveID, bootSuffix))
			sataCount++

		case "nvme":
			if serial == "" {
				serial = strings.ToUpper(driveID)
			}
			args = append(args, "-device", fmt.Sprintf("nvme,drive=%s,serial=%s%s",
				driveID, serial, bootSuffix))

		default:
			args = append(args, "-device", fmt.Sprintf("virtio-blk-pci,drive=%s%s",
				driveID, bootSuffix))
		}
	}

	args = append(args, "-drive", fmt.Sprintf("file=%s,if=none,id=drive0,format=qcow2,%s,discard=unmap", rootDiskPath, cacheOpt))
	attachDevice(rootBus, "drive0", "GORGON0", true)

	for i, dk := range extraSpecs {
		dp := extraPaths[dk.Name]
		id := fmt.Sprintf("extra%d", i)
		args = append(args, "-drive", fmt.Sprintf("file=%s,if=none,id=%s,format=%s,%s", dp, id, dk.Format, cacheOpt))
		serial := dk.Serial
		if serial == "" {
			serial = fmt.Sprintf("GORGON%d", i+1)
		}
		attachDevice(dk.Bus, id, serial, false)
	}

	if seedISO != "" {
		args = append(args,
			"-drive", fmt.Sprintf("file=%s,if=none,id=cidata0,format=raw,readonly=on", seedISO),
			"-device", "virtio-blk-pci,drive=cidata0",
		)
	}

	return args
}
