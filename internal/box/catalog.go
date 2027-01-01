package box

import (
	"fmt"
	"os"
	"strings"

	"github.com/aladrin/gorgon/internal/config"
)

// CatalogEntry describes a built-in vendor-direct or Vagrant-registry OS image recipe.
type CatalogEntry struct {
	Name          string `json:"name"`
	Arch          string `json:"arch"`
	OSFamily      string `json:"os_family"`
	Format        string `json:"format"` // "qcow2", "devuan-autoinstall", "openbsd-autoinstall", "vagrant-box", "vagrant-cloud"
	Firmware      string `json:"firmware"`
	DiskBus       string `json:"disk_bus,omitempty"`
	NICModel      string `json:"nic_model,omitempty"`
	MachineType   string `json:"machine_type,omitempty"`
	Provider      string `json:"provider,omitempty"`
	URL           string `json:"url"`
	ChecksumURL   string `json:"checksum_url,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	SignifySigURL string `json:"signify_sig_url,omitempty"`
	SignifyPub    string `json:"signify_pub,omitempty"`
}

var aliasMap = map[string]string{
	"bento/rockylinux-9":       "rockylinux/9",
	"rocky/9":                  "rockylinux/9",
	"generic/rocky9":           "rockylinux/9",
	"alma/9":                   "almalinux/9",
	"bento/almalinux-9":        "almalinux/9",
	"centos/9-stream":          "centos/stream9",
	"debian/12":                "debian/bookworm64",
	"generic/debian12":         "debian/bookworm64",
	"bento/debian-12":          "debian/bookworm64",
	"debian/12-arm64":          "debian/bookworm-arm64",
	"debian/13":                "debian/trixie64",
	"generic/debian13":         "debian/trixie64",
	"debian/13-arm64":          "debian/trixie-arm64",
	"devuan/6":                 "devuan/excalibur64",
	"devuan/6.1":               "devuan/excalibur64",
	"devuan/6.1.1":             "devuan/excalibur64",
	"devuan/excalibur":         "devuan/excalibur64",
	"generic/devuan6":          "devuan/excalibur64",
	"ubuntu/24.04":             "ubuntu/noble64",
	"bento/ubuntu-24.04":       "ubuntu/noble64",
	"generic/ubuntu2404":       "ubuntu/noble64",
	"ubuntu/24.04-arm64":       "ubuntu/noble-arm64",
	"bento/ubuntu-24.04-arm64": "ubuntu/noble-arm64",
	"opensuse/leap":            "opensuse/leap-15.6",
	"bento/opensuse-leap-15.6": "opensuse/leap-15.6",
	"arch/cloud":               "archlinux/cloud",
	"freebsd/14":               "freebsd/14.5-zfs",
	"freebsd/14-zfs":           "freebsd/14.5-zfs",
	"freebsd/14.2-zfs":         "freebsd/14.5-zfs",
	"freebsd/15":               "freebsd/15.2-zfs",
	"freebsd/15-zfs":           "freebsd/15.2-zfs",
	"generic/openbsd8":         "openbsd/8.0",
	"openbsd/8":                "openbsd/8.0",
}

// CanonicalName maps legacy Vagrant box aliases (such as bento/rockylinux-9) to canonical names.
func CanonicalName(name string) string {
	trimmed := strings.TrimSpace(name)
	if mapped, ok := aliasMap[strings.ToLower(trimmed)]; ok {
		return mapped
	}
	return trimmed
}

// BuiltinCatalog returns the built-in vendor-direct OS image entries.
func BuiltinCatalog() []CatalogEntry {
	obsdMirror := strings.TrimRight(strings.TrimSpace(os.Getenv("GORGON_OPENBSD_MIRROR")), "/")
	if obsdMirror == "" {
		obsdMirror = "https://cdn.openbsd.org/pub/OpenBSD"
	}
	devuanMirror := strings.TrimRight(strings.TrimSpace(os.Getenv("GORGON_DEVUAN_MIRROR")), "/")
	if devuanMirror == "" {
		devuanMirror = "https://files.devuan.org"
	}

	return []CatalogEntry{
		{
			Name:        "rockylinux/9",
			Arch:        "amd64",
			OSFamily:    "el",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2",
			ChecksumURL: "https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2.CHECKSUM",
		},
		{
			Name:        "rockylinux/9",
			Arch:        "arm64",
			OSFamily:    "el",
			Format:      "qcow2",
			Firmware:    "uefi",
			URL:         "https://dl.rockylinux.org/pub/rocky/9/images/aarch64/Rocky-9-GenericCloud-Base.latest.aarch64.qcow2",
			ChecksumURL: "https://dl.rockylinux.org/pub/rocky/9/images/aarch64/Rocky-9-GenericCloud-Base.latest.aarch64.qcow2.CHECKSUM",
		},
		{
			Name:        "almalinux/9",
			Arch:        "amd64",
			OSFamily:    "el",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2",
			ChecksumURL: "https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/CHECKSUM",
		},
		{
			Name:        "almalinux/9",
			Arch:        "arm64",
			OSFamily:    "el",
			Format:      "qcow2",
			Firmware:    "uefi",
			URL:         "https://repo.almalinux.org/almalinux/9/cloud/aarch64/images/AlmaLinux-9-GenericCloud-latest.aarch64.qcow2",
			ChecksumURL: "https://repo.almalinux.org/almalinux/9/cloud/aarch64/images/CHECKSUM",
		},
		{
			Name:        "centos/stream9",
			Arch:        "amd64",
			OSFamily:    "el",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://cloud.centos.org/centos/9-stream/x86_64/images/CentOS-Stream-GenericCloud-9-latest.x86_64.qcow2",
			ChecksumURL: "https://cloud.centos.org/centos/9-stream/x86_64/images/CentOS-Stream-GenericCloud-9-latest.x86_64.qcow2.SHA256SUM",
		},
		{
			Name:        "centos/stream9",
			Arch:        "arm64",
			OSFamily:    "el",
			Format:      "qcow2",
			Firmware:    "uefi",
			URL:         "https://cloud.centos.org/centos/9-stream/aarch64/images/CentOS-Stream-GenericCloud-9-latest.aarch64.qcow2",
			ChecksumURL: "https://cloud.centos.org/centos/9-stream/aarch64/images/CentOS-Stream-GenericCloud-9-latest.aarch64.qcow2.SHA256SUM",
		},
		{
			Name:        "debian/bookworm64",
			Arch:        "amd64",
			OSFamily:    "debian",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2",
			ChecksumURL: "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS",
		},
		{
			Name:        "debian/bookworm-arm64",
			Arch:        "arm64",
			OSFamily:    "debian",
			Format:      "qcow2",
			Firmware:    "uefi",
			URL:         "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-arm64.qcow2",
			ChecksumURL: "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS",
		},
		{
			Name:        "debian/trixie64",
			Arch:        "amd64",
			OSFamily:    "debian",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2",
			ChecksumURL: "https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS",
		},
		{
			Name:        "debian/trixie-arm64",
			Arch:        "arm64",
			OSFamily:    "debian",
			Format:      "qcow2",
			Firmware:    "uefi",
			URL:         "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-arm64.qcow2",
			ChecksumURL: "https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS",
		},
		{
			Name:        "devuan/excalibur64",
			Arch:        "amd64",
			OSFamily:    "debian",
			Format:      "devuan-autoinstall",
			Firmware:    "bios",
			URL:         fmt.Sprintf("%s/devuan_excalibur/installer-iso/devuan_excalibur_6.1.1_amd64_netinstall.iso", devuanMirror),
			ChecksumURL: fmt.Sprintf("%s/devuan_excalibur/installer-iso/SHA256SUMS.txt", devuanMirror),
			SHA256:      Devuan611NetinstallSHA256,
		},
		{
			Name:        "ubuntu/noble64",
			Arch:        "amd64",
			OSFamily:    "debian",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
			ChecksumURL: "https://cloud-images.ubuntu.com/noble/current/SHA256SUMS",
		},
		{
			Name:        "ubuntu/noble-arm64",
			Arch:        "arm64",
			OSFamily:    "debian",
			Format:      "qcow2",
			Firmware:    "uefi",
			URL:         "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-arm64.img",
			ChecksumURL: "https://cloud-images.ubuntu.com/noble/current/SHA256SUMS",
		},
		{
			Name:        "opensuse/leap-15.6",
			Arch:        "amd64",
			OSFamily:    "suse",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://download.opensuse.org/distribution/leap/15.6/appliances/openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2",
			ChecksumURL: "https://download.opensuse.org/distribution/leap/15.6/appliances/openSUSE-Leap-15.6-Minimal-VM.x86_64-Cloud.qcow2.sha256",
		},
		{
			Name:        "opensuse/leap-15.6",
			Arch:        "arm64",
			OSFamily:    "suse",
			Format:      "qcow2",
			Firmware:    "uefi",
			URL:         "https://download.opensuse.org/ports/aarch64/distribution/leap/15.6/appliances/openSUSE-Leap-15.6-Minimal-VM.aarch64-Cloud.qcow2",
			ChecksumURL: "https://download.opensuse.org/ports/aarch64/distribution/leap/15.6/appliances/openSUSE-Leap-15.6-Minimal-VM.aarch64-Cloud.qcow2.sha256",
		},
		{
			Name:        "archlinux/cloud",
			Arch:        "amd64",
			OSFamily:    "arch",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://fastly.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2",
			ChecksumURL: "https://fastly.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2.SHA256",
		},
		{
			Name:        "freebsd/14.5-zfs",
			Arch:        "amd64",
			OSFamily:    "freebsd",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://download.freebsd.org/releases/VM-IMAGES/14.5-RELEASE/amd64/Latest/FreeBSD-14.5-RELEASE-amd64-BASIC-CLOUDINIT-zfs.qcow2.xz",
			ChecksumURL: "https://download.freebsd.org/releases/VM-IMAGES/14.5-RELEASE/amd64/Latest/CHECKSUM.SHA256",
		},
		{
			Name:        "freebsd/15.2-zfs",
			Arch:        "amd64",
			OSFamily:    "freebsd",
			Format:      "qcow2",
			Firmware:    "bios",
			URL:         "https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest/FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-zfs.qcow2.xz",
			ChecksumURL: "https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest/CHECKSUM.SHA256",
		},
		{
			Name:          "openbsd/8.0",
			Arch:          "amd64",
			OSFamily:      "openbsd",
			Format:        "openbsd-autoinstall",
			Firmware:      "bios",
			URL:           fmt.Sprintf("%s/8.0/amd64/install80.img", obsdMirror),
			SignifySigURL: fmt.Sprintf("%s/8.0/amd64/SHA256.sig", obsdMirror),
		},
	}
}

// ResolveCatalogEntry merges built-in catalog defaults with any custom boxes: entry in gorgon.yaml.
func ResolveCatalogEntry(name, arch string, custom map[string]config.BoxSpec) (CatalogEntry, error) {
	canon := CanonicalName(name)
	if strings.TrimSpace(arch) == "" {
		arch = "amd64"
	}

	var base CatalogEntry
	found := false
	for _, ent := range BuiltinCatalog() {
		if ent.Name == canon && ent.Arch == arch {
			base = ent
			found = true
			break
		}
	}

	if spec, ok := custom[name]; ok {
		base = mergeCustomSpec(base, canon, arch, spec)
		found = true
	} else if spec, ok := custom[canon]; ok {
		base = mergeCustomSpec(base, canon, arch, spec)
		found = true
	}

	if !found {
		return CatalogEntry{}, fmt.Errorf("box: unknown box %q (%s); declare under boxes: or run 'gorgon box add'", name, arch)
	}
	return base, nil
}

func mergeCustomSpec(base CatalogEntry, name, arch string, spec config.BoxSpec) CatalogEntry {
	out := base
	out.Name = name
	if strings.TrimSpace(spec.Arch) != "" {
		out.Arch = strings.TrimSpace(spec.Arch)
	} else if out.Arch == "" {
		out.Arch = arch
	}
	if strings.TrimSpace(spec.URL) != "" {
		out.URL = strings.TrimSpace(spec.URL)
		// Clear built-in checksum URL when overriding URL unless SHA256 or SignifySigURL is set.
		out.ChecksumURL = ""
	}
	if strings.TrimSpace(spec.SHA256) != "" {
		out.SHA256 = strings.ToLower(strings.TrimSpace(spec.SHA256))
	}
	if strings.TrimSpace(spec.SignifyPub) != "" {
		out.SignifyPub = strings.TrimSpace(spec.SignifyPub)
	}
	if strings.TrimSpace(spec.SignifySigURL) != "" {
		out.SignifySigURL = strings.TrimSpace(spec.SignifySigURL)
	}
	if strings.TrimSpace(spec.OSFamily) != "" {
		out.OSFamily = strings.ToLower(strings.TrimSpace(spec.OSFamily))
	} else if out.OSFamily == "" {
		out.OSFamily = InferOSFamily(name)
	}
	if strings.TrimSpace(spec.Format) != "" {
		out.Format = strings.TrimSpace(spec.Format)
	} else if out.Format == "" {
		if strings.HasPrefix(out.URL, "vagrant://") {
			out.Format = "vagrant-cloud"
		} else if strings.HasSuffix(strings.ToLower(out.URL), ".box") {
			out.Format = "vagrant-box"
		} else {
			out.Format = "qcow2"
		}
	}
	if strings.TrimSpace(spec.Firmware) != "" {
		out.Firmware = strings.ToLower(strings.TrimSpace(spec.Firmware))
	} else if out.Firmware == "" {
		if out.Arch == "arm64" {
			out.Firmware = "uefi"
		} else {
			out.Firmware = "bios"
		}
	}
	if strings.TrimSpace(spec.DiskBus) != "" {
		out.DiskBus = strings.ToLower(strings.TrimSpace(spec.DiskBus))
	}
	if strings.TrimSpace(spec.NICModel) != "" {
		out.NICModel = strings.ToLower(strings.TrimSpace(spec.NICModel))
	}
	if strings.TrimSpace(spec.MachineType) != "" {
		out.MachineType = strings.ToLower(strings.TrimSpace(spec.MachineType))
	}
	if strings.TrimSpace(spec.Provider) != "" {
		out.Provider = strings.ToLower(strings.TrimSpace(spec.Provider))
	}
	return out
}

// InferOSFamily classifies a box name across BSD, illumos, Solaris, Plan 9, and Linux families.
func InferOSFamily(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "openbsd"):
		return "openbsd"
	case strings.Contains(lower, "dragonfly"):
		return "dragonfly"
	case strings.Contains(lower, "freebsd"):
		return "freebsd"
	case strings.Contains(lower, "netbsd"):
		return "netbsd"
	case strings.Contains(lower, "openindiana") || strings.Contains(lower, "omnios") ||
		strings.Contains(lower, "tribblix") || strings.Contains(lower, "smartos") ||
		strings.Contains(lower, "illumos") || strings.Contains(lower, "dilos"):
		return "illumos"
	case strings.Contains(lower, "solaris"):
		return "solaris"
	case strings.Contains(lower, "9front") || strings.Contains(lower, "plan9"):
		return "plan9"
	case strings.Contains(lower, "sles") || strings.Contains(lower, "opensuse") ||
		strings.Contains(lower, "suse") || strings.Contains(lower, "leap") ||
		strings.Contains(lower, "tumbleweed"):
		return "suse"
	case strings.Contains(lower, "arch"):
		return "arch"
	case strings.Contains(lower, "alpine"):
		return "alpine"
	case strings.Contains(lower, "gentoo"):
		return "gentoo"
	case strings.Contains(lower, "rocky") || strings.Contains(lower, "alma") ||
		strings.Contains(lower, "centos") || strings.Contains(lower, "fedora") ||
		strings.Contains(lower, "oracle") || strings.Contains(lower, "amazonlinux") ||
		strings.Contains(lower, "el8") || strings.Contains(lower, "el9") || strings.Contains(lower, "rhel"):
		return "el"
	case strings.Contains(lower, "debian") || strings.Contains(lower, "devuan") ||
		strings.Contains(lower, "ubuntu") || strings.Contains(lower, "bookworm") ||
		strings.Contains(lower, "trixie") || strings.Contains(lower, "excalibur") ||
		strings.Contains(lower, "daedalus") || strings.Contains(lower, "chimaera") ||
		strings.Contains(lower, "bullseye") || strings.Contains(lower, "noble") ||
		strings.Contains(lower, "jammy"):
		return "debian"
	default:
		return "linux"
	}
}

func inferOSFamily(name string) string {
	return InferOSFamily(name)
}
