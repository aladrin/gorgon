package box

import (
	"fmt"
	"os"
	"strings"

	"github.com/aladrin/gorgon/internal/config"
)

// CatalogEntry describes a built-in vendor-direct OS image recipe.
type CatalogEntry struct {
	Name          string `json:"name"`
	Arch          string `json:"arch"`
	OSFamily      string `json:"os_family"`
	Format        string `json:"format"` // "qcow2" or "openbsd-autoinstall"
	Firmware      string `json:"firmware"`
	URL           string `json:"url"`
	ChecksumURL   string `json:"checksum_url,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	SignifySigURL string `json:"signify_sig_url,omitempty"`
	SignifyPub    string `json:"signify_pub,omitempty"`
}

var aliasMap = map[string]string{
	"bento/rockylinux-9": "rockylinux/9",
	"rocky/9":            "rockylinux/9",
	"generic/rocky9":     "rockylinux/9",
	"debian/12":          "debian/bookworm64",
	"generic/debian12":   "debian/bookworm64",
	"debian/12-arm64":    "debian/bookworm-arm64",
	"ubuntu/24.04":       "ubuntu/noble64",
	"generic/ubuntu2404": "ubuntu/noble64",
	"generic/openbsd8":   "openbsd/8.0",
	"openbsd/8":          "openbsd/8.0",
}

// CanonicalName maps legacy Vagrant box aliases (such as bento/rockylinux-9) to vendor-direct names.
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
		out.OSFamily = strings.TrimSpace(spec.OSFamily)
	} else if out.OSFamily == "" {
		out.OSFamily = inferOSFamily(name)
	}
	if strings.TrimSpace(spec.Format) != "" {
		out.Format = strings.TrimSpace(spec.Format)
	} else if out.Format == "" {
		out.Format = "qcow2"
	}
	if strings.TrimSpace(spec.Firmware) != "" {
		out.Firmware = strings.TrimSpace(spec.Firmware)
	} else if out.Firmware == "" {
		if out.Arch == "arm64" {
			out.Firmware = "uefi"
		} else {
			out.Firmware = "bios"
		}
	}
	return out
}

func inferOSFamily(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "openbsd"):
		return "openbsd"
	case strings.Contains(lower, "rocky") || strings.Contains(lower, "alma") || strings.Contains(lower, "el9") || strings.Contains(lower, "rhel"):
		return "el"
	case strings.Contains(lower, "debian") || strings.Contains(lower, "ubuntu"):
		return "debian"
	default:
		return "linux"
	}
}
