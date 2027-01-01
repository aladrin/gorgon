package qemu

import (
	"strings"
	"testing"

	"github.com/aladrin/gorgon/internal/box"
	"github.com/aladrin/gorgon/internal/config"
)

func TestBuildStorageArgsMultiControllerBuses(t *testing.T) {
	t.Parallel()

	// DragonFly BSD layout: root on LSI SCSI (da0), extra scratch disks on VirtIO-blk (vbd0, vbd1).
	dfExtra := []config.DiskSpec{
		{Name: "h2", SizeGB: 4, Format: "qcow2", Bus: "virtio"},
		{Name: "ufs", SizeGB: 2, Format: "qcow2", Bus: "virtio"},
	}
	dfPaths := map[string]string{"h2": "/tmp/h2.qcow2", "ufs": "/tmp/ufs.qcow2"}
	dfJoined := strings.Join(BuildStorageArgs("/tmp/root.qcow2", "lsi", "cache=writeback", dfExtra, dfPaths, ""), " ")
	for _, want := range []string{
		"lsi53c895a,id=lsi0",
		"scsi-hd,bus=lsi0.0,scsi-id=0,drive=drive0,bootindex=1",
		"virtio-blk-pci,drive=extra0",
		"virtio-blk-pci,drive=extra1",
	} {
		if !strings.Contains(dfJoined, want) {
			t.Fatalf("DragonFly storage args missing %q:\n%s", want, dfJoined)
		}
	}

	// NetBSD layout: root + two scratch disks sharing one LSI controller (sd0, sd1, sd2).
	nbExtra := []config.DiskSpec{
		{Name: "ffs", SizeGB: 2, Format: "qcow2", Bus: "lsi"},
		{Name: "zfs", SizeGB: 2, Format: "qcow2", Bus: "lsi"},
	}
	nbPaths := map[string]string{"ffs": "/tmp/ffs.qcow2", "zfs": "/tmp/zfs.qcow2"}
	nbJoined := strings.Join(BuildStorageArgs("/tmp/nb.qcow2", "lsi", "cache=writeback", nbExtra, nbPaths, ""), " ")
	if strings.Count(nbJoined, "lsi53c895a") != 1 {
		t.Fatalf("expected single lsi53c895a controller for 3 SCSI targets:\n%s", nbJoined)
	}
	for _, want := range []string{"scsi-id=0,drive=drive0", "scsi-id=1,drive=extra0", "scsi-id=2,drive=extra1"} {
		if !strings.Contains(nbJoined, want) {
			t.Fatalf("NetBSD storage args missing %q:\n%s", want, nbJoined)
		}
	}

	// VirtualBox SLES SATA root + VirtIO-SCSI scratch disk.
	slesExtra := []config.DiskSpec{{Name: "data", SizeGB: 8, Format: "qcow2", Bus: "scsi"}}
	slesPaths := map[string]string{"data": "/tmp/data.qcow2"}
	slesJoined := strings.Join(BuildStorageArgs("/tmp/sles.qcow2", "sata", "cache=writeback", slesExtra, slesPaths, ""), " ")
	for _, want := range []string{
		"ich9-ahci,id=sata0",
		"ide-hd,bus=sata0.0,drive=drive0,bootindex=1",
		"virtio-scsi-pci,id=vscsi0",
		"scsi-hd,bus=vscsi0.0,channel=0,scsi-id=0,lun=0,drive=extra0",
	} {
		if !strings.Contains(slesJoined, want) {
			t.Fatalf("SATA+VirtIO-SCSI storage args missing %q:\n%s", want, slesJoined)
		}
	}
}

func TestResolveMachineHardwarePlan9IllumosAndVirtualBoxDefaults(t *testing.T) {
	t.Parallel()

	p9Meta := &box.Metadata{Name: "9front/amd64", Arch: "amd64", OSFamily: "plan9"}
	bus, mach, nic, serial, wait := ResolveMachineHardware(config.MachineSpec{Arch: "amd64"}, p9Meta, "q35")
	if bus != "virtio" || mach != "pc" || nic != "virtio-net-pci" || serial != "socket" || wait {
		t.Fatalf("unexpected 9front defaults: bus=%s mach=%s nic=%s serial=%s wait=%v", bus, mach, nic, serial, wait)
	}
	if NeedsSeedISO("plan9", false) || NeedsSeedISO("suse", true) {
		t.Fatal("expected NeedsSeedISO=false for plan9 and imported Vagrant boxes")
	}

	oiMeta := &box.Metadata{Name: "openindiana/hipster", Arch: "amd64", OSFamily: "illumos", VagrantBox: true}
	bus, mach, nic, serial, wait = ResolveMachineHardware(config.MachineSpec{Arch: "amd64"}, oiMeta, "q35")
	if bus != "virtio" || mach != "pc" || nic != "virtio-net-pci" || serial != "file" || !wait {
		t.Fatalf("unexpected OpenIndiana defaults: bus=%s mach=%s nic=%s serial=%s wait=%v", bus, mach, nic, serial, wait)
	}

	vboxMeta := &box.Metadata{Name: "cion/sles15_minimal", OSFamily: "suse", DiskBus: "sata", NICModel: "e1000", VagrantBox: true}
	bus, mach, nic, serial, wait = ResolveMachineHardware(config.MachineSpec{Arch: "amd64"}, vboxMeta, "q35")
	if bus != "sata" || mach != "q35" || nic != "e1000" || serial != "file" || !wait {
		t.Fatalf("unexpected VirtualBox SLES defaults: bus=%s mach=%s nic=%s serial=%s wait=%v", bus, mach, nic, serial, wait)
	}
}

func TestBuildGuestNetworkScriptMultiOS(t *testing.T) {
	t.Parallel()

	spec := config.MachineSpec{
		Hostname: "peer-node",
		NICs: []config.NICSpec{
			{Network: "lan", IP: "10.240.50.12/24", MAC: "52:54:00:aa:bb:cc", MTU: 9000},
		},
	}
	for fam, needle := range map[string]string{
		"freebsd":   "sysrc -q hostname=",
		"dragonfly": "ifconfig \"$iface\" mtu 9000",
		"netbsd":    "/etc/ifconfig.${iface}",
		"illumos":   "dladm show-phys -m -p -o LINK,ADDRESS",
		"solaris":   "/usr/xpg4/bin",
		"suse":      "/sys/class/net/*/address",
	} {
		out := BuildGuestNetworkScript(fam, spec)
		if !strings.Contains(out, needle) || !strings.Contains(out, "52:54:00:aa:bb:cc") {
			t.Fatalf("OS family %s script missing %q:\n%s", fam, needle, out)
		}
	}
}

func TestNeedsPostBootGuestNetDevuanSysvinit(t *testing.T) {
	t.Parallel()

	spec := config.MachineSpec{
		Hostname: "devuan6-dns",
		NICs: []config.NICSpec{
			{Network: "lan", IP: "10.241.77.10/24", MAC: "52:54:00:11:22:33", MTU: 9000},
		},
	}
	if NeedsPostBootGuestNet("debian", false, "debian/trixie64", "", spec) {
		t.Fatalf("expected NeedsPostBootGuestNet=false for cloud-init debian/trixie64")
	}
	if !NeedsPostBootGuestNet("debian", false, "devuan/excalibur64", "sysvinit", spec) {
		t.Fatalf("expected NeedsPostBootGuestNet=true for devuan/excalibur64 (sysvinit)")
	}
	script := BuildGuestNetworkScript("debian", spec)
	for _, want := range []string{
		"rm -f /etc/network/interfaces.d/90-gorgon-*",
		"/sys/class/net/*/address",
		"ip link set dev \"$iface\" mtu 9000",
		"ip addr add '10.241.77.10/24' dev \"$iface\"",
		"/etc/network/interfaces.d/90-gorgon-${iface}",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("Devuan/Linux guest network script missing %q:\n%s", want, script)
		}
	}
}
