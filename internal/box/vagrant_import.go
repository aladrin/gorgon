package box

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aladrin/gorgon/internal/signify"
)

// VagrantPullOptions configures downloading and converting a box from HCP Vagrant Registry (/api/v2/vagrant).
type VagrantPullOptions struct {
	Tag         string
	AliasName   string
	Version     string
	Provider    string // "", "libvirt", "qemu", or "virtualbox"
	Arch        string
	OSFamily    string
	Firmware    string
	DiskBus     string
	NICModel    string
	MachineType string
}

type vagrantCatalogDoc struct {
	Tag      string              `json:"tag"`
	Versions []vagrantVersionDoc `json:"versions"`
}

type vagrantVersionDoc struct {
	Version   string               `json:"version"`
	Status    string               `json:"status"`
	Providers []vagrantProviderDoc `json:"providers"`
}

type vagrantProviderDoc struct {
	Name         string `json:"name"`
	Architecture string `json:"architecture"`
	URL          string `json:"url"`
	DownloadURL  string `json:"download_url"`
	Checksum     string `json:"checksum"`
	ChecksumType string `json:"checksum_type"`
}

type vagrantBoxMetaDoc struct {
	Provider string `json:"provider"`
	Format   string `json:"format"`
	Disks    []struct {
		Path   string `json:"path"`
		Format string `json:"format"`
	} `json:"disks"`
}

var (
	vfDiskBusRe  = regexp.MustCompile(`disk_bus\s*=\s*['"]([a-zA-Z0-9_-]+)['"]`)
	vfNICModelRe = regexp.MustCompile(`nic_model_type\s*=\s*['"]([a-zA-Z0-9_-]+)['"]`)
	numSplitRe   = regexp.MustCompile(`(\d+)`)
)

// AddFileWithOptions imports a local .qcow2, .img, .vmdk, .vdi, or Vagrant .box archive into $GORGON_HOME/boxes.
func (m *Manager) AddFileWithOptions(ctx context.Context, srcPath string, opts ImportOptions) (*Metadata, error) {
	canon := CanonicalName(opts.Name)
	if strings.TrimSpace(canon) == "" {
		return nil, errors.New("box: box name is required")
	}
	arch := strings.ToLower(strings.TrimSpace(opts.Arch))
	if arch == "" {
		if strings.Contains(strings.ToLower(canon), "arm64") || strings.Contains(strings.ToLower(canon), "aarch64") {
			arch = "arm64"
		} else {
			arch = "amd64"
		}
	}
	osFam := strings.ToLower(strings.TrimSpace(opts.OSFamily))
	if osFam == "" {
		osFam = InferOSFamily(canon)
	}
	fw := strings.ToLower(strings.TrimSpace(opts.Firmware))
	if fw == "" {
		if arch == "arm64" {
			fw = "uefi"
		} else {
			fw = "bios"
		}
	}

	absSrc, err := filepath.Abs(srcPath)
	if err != nil {
		return nil, err
	}
	isArchive, err := looksLikeTarBoxArchive(absSrc)
	if err != nil {
		return nil, err
	}

	opts.Name = canon
	opts.Arch = arch
	opts.OSFamily = osFam
	opts.Firmware = fw
	if opts.SourceURL == "" {
		opts.SourceURL = "file://" + absSrc
	}
	if opts.VerifiedBy == "" {
		opts.VerifiedBy = "local-sha256"
	}

	if isArchive {
		return m.importVagrantBoxArchive(ctx, absSrc, "", opts)
	}

	// Detect sibling Vagrantfile/metadata.json when importing directly from ~/.vagrant.d/boxes/.../libvirt/box*.img.
	srcDir := filepath.Dir(absSrc)
	vfPath := filepath.Join(srcDir, "Vagrantfile")
	metaJSONPath := filepath.Join(srcDir, "metadata.json")
	provider := ""
	if rawMeta, err := os.ReadFile(metaJSONPath); err == nil {
		var bm vagrantBoxMetaDoc
		if json.Unmarshal(rawMeta, &bm) == nil && bm.Provider != "" {
			provider = strings.ToLower(strings.TrimSpace(bm.Provider))
			opts.VagrantBox = true
		}
	}
	if _, err := os.Stat(vfPath); err == nil {
		opts.VagrantBox = true
		vfBus, vfNIC := inspectEmbeddedVagrantfile(vfPath)
		if opts.DiskBus == "" && vfBus != "" {
			opts.DiskBus = vfBus
		}
		if opts.NICModel == "" && vfNIC != "" {
			opts.NICModel = vfNIC
		}
	}
	if opts.VagrantBox && opts.DiskBus == "" && (osFam == "freebsd" || osFam == "dragonfly" || osFam == "netbsd") {
		opts.DiskBus = "lsi"
	}
	if opts.MachineType == "" && osFam == "plan9" {
		opts.MachineType = "pc"
	}

	boxDir := filepath.Join(m.BoxesDir, BoxSlug(canon, arch))
	if err := os.MkdirAll(boxDir, 0o755); err != nil {
		return nil, err
	}
	dstDisk := filepath.Join(boxDir, "box.qcow2")
	tmpDisk := fmt.Sprintf("%s.part-%d", dstDisk, os.Getpid())
	defer func() { _ = os.Remove(tmpDisk) }()

	digest, err := ensureQCOW2File(ctx, absSrc, tmpDisk)
	if err != nil {
		return nil, err
	}
	if err := os.Rename(tmpDisk, dstDisk); err != nil {
		return nil, err
	}

	meta := &Metadata{
		Name:        canon,
		Arch:        arch,
		OSFamily:    osFam,
		Firmware:    fw,
		DiskBus:     opts.DiskBus,
		NICModel:    opts.NICModel,
		MachineType: opts.MachineType,
		VagrantBox:  opts.VagrantBox,
		Provider:    provider,
		DiskPath:    dstDisk,
		SHA256:      digest,
		SourceURL:   opts.SourceURL,
		VerifiedBy:  opts.VerifiedBy,
		CreatedAt:   time.Now().UTC(),
	}
	if err := writeMetadata(filepath.Join(boxDir, "metadata.json"), meta); err != nil {
		return nil, err
	}
	m.Logf("==> box: Added local box '%s' (%s, %s, bus=%s, sha256=%s)",
		canon, arch, osFam, defaultStr(meta.DiskBus, "virtio"), digest[:12])
	return meta, nil
}

// AddVagrantCloud resolves a box from HCP Vagrant API v2, downloads its .box archive, converts any VMDK to qcow2,
// verifies upstream checksums when published, and cleans up temporary archive/VMDK artifacts.
func (m *Manager) AddVagrantCloud(ctx context.Context, opts VagrantPullOptions) (*Metadata, error) {
	tag := strings.Trim(strings.TrimSpace(opts.Tag), "/")
	if !strings.Contains(tag, "/") {
		return nil, fmt.Errorf("box: Vagrant registry tag must be <org>/<box>, got %q", tag)
	}
	targetName := strings.TrimSpace(opts.AliasName)
	if targetName == "" {
		targetName = tag
	}
	canon := CanonicalName(targetName)

	arch := strings.ToLower(strings.TrimSpace(opts.Arch))
	if arch == "" {
		lowerTag := strings.ToLower(tag)
		if strings.Contains(lowerTag, "aarch64") || strings.Contains(lowerTag, "arm64") {
			arch = "arm64"
		} else {
			arch = "amd64"
		}
	}

	apiURL := fmt.Sprintf("%s/api/v2/vagrant/%s", strings.TrimRight(m.VagrantAPIBase, "/"), tag)
	m.Logf("==> box: Querying Vagrant registry metadata %s...", apiURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Vagrant/2.4.3 (+gorgon)")

	resp, err := m.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("box: query Vagrant registry %s: %w", tag, err)
	}
	rawDoc, rErr := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	_ = resp.Body.Close()
	if rErr != nil {
		return nil, rErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("box: Vagrant registry %s returned HTTP %d", tag, resp.StatusCode)
	}

	var doc vagrantCatalogDoc
	if err := json.Unmarshal(rawDoc, &doc); err != nil {
		return nil, fmt.Errorf("box: decode Vagrant registry JSON for %s: %w", tag, err)
	}

	verStr, provDoc, err := selectVagrantProvider(doc, tag, opts.Version, opts.Provider, arch)
	if err != nil {
		return nil, err
	}
	dlURL := strings.TrimSpace(provDoc.DownloadURL)
	if dlURL == "" {
		dlURL = strings.TrimSpace(provDoc.URL)
	}
	if dlURL == "" {
		return nil, fmt.Errorf("box: Vagrant registry %s v%s (%s) has empty download URL", tag, verStr, provDoc.Name)
	}

	dlDir := filepath.Join(m.BoxesDir, "_downloads")
	if err := os.MkdirAll(dlDir, 0o755); err != nil {
		return nil, err
	}
	tmpBox := filepath.Join(dlDir, fmt.Sprintf("vagrant-%s-%s-%d.box",
		strings.ReplaceAll(tag, "/", "_"), arch, os.Getpid()))
	defer func() { _ = os.Remove(tmpBox) }()

	m.Logf("==> box: Downloading Vagrant box %s v%s (%s/%s)...", tag, verStr, provDoc.Name, arch)
	sha256Hex, sha512Hex, err := m.downloadAndHash(ctx, dlURL, tmpBox)
	if err != nil {
		return nil, err
	}

	verifiedBy := fmt.Sprintf("vagrantcloud-%s-sha256", provDoc.Name)
	wantSum := strings.ToLower(strings.TrimSpace(provDoc.Checksum))
	switch strings.ToLower(strings.TrimSpace(provDoc.ChecksumType)) {
	case "sha256":
		if len(wantSum) == 64 {
			if subtle.ConstantTimeCompare([]byte(sha256Hex), []byte(wantSum)) != 1 {
				return nil, fmt.Errorf("%w: %s got %s, want %s", ErrChecksumMismatch, tag, sha256Hex, wantSum)
			}
			verifiedBy = "vagrantcloud-sha256"
		}
	case "sha512":
		if len(wantSum) == 128 {
			if subtle.ConstantTimeCompare([]byte(sha512Hex), []byte(wantSum)) != 1 {
				return nil, fmt.Errorf("%w: %s got %s, want %s", ErrChecksumMismatch, tag, sha512Hex, wantSum)
			}
			verifiedBy = "vagrantcloud-sha512"
		}
	}

	osFam := strings.ToLower(strings.TrimSpace(opts.OSFamily))
	if osFam == "" {
		osFam = InferOSFamily(canon)
	}
	fw := strings.ToLower(strings.TrimSpace(opts.Firmware))
	if fw == "" {
		if arch == "arm64" {
			fw = "uefi"
		} else {
			fw = "bios"
		}
	}

	return m.importVagrantBoxArchive(ctx, tmpBox, provDoc.Name, ImportOptions{
		Name:        canon,
		Arch:        arch,
		OSFamily:    osFam,
		Firmware:    fw,
		DiskBus:     opts.DiskBus,
		NICModel:    opts.NICModel,
		MachineType: opts.MachineType,
		VagrantBox:  true,
		SourceURL:   fmt.Sprintf("vagrant://%s@%s (%s)", tag, verStr, provDoc.Name),
		VerifiedBy:  verifiedBy,
	})
}

func (m *Manager) pullRemoteVagrantBox(ctx context.Context, entry CatalogEntry) (*Metadata, error) {
	dlDir := filepath.Join(m.BoxesDir, "_downloads")
	if err := os.MkdirAll(dlDir, 0o755); err != nil {
		return nil, err
	}
	tmpBox := filepath.Join(dlDir, fmt.Sprintf("remote-%d.box", os.Getpid()))
	defer func() { _ = os.Remove(tmpBox) }()

	m.Logf("==> box: Downloading Vagrant .box archive %s...", entry.URL)
	sha256Hex, _, err := m.downloadAndHash(ctx, entry.URL, tmpBox)
	if err != nil {
		return nil, err
	}
	verifiedBy := "https-sha256"
	if entry.SHA256 != "" {
		if subtle.ConstantTimeCompare([]byte(sha256Hex), []byte(strings.ToLower(entry.SHA256))) != 1 {
			return nil, fmt.Errorf("%w: %s got %s, want %s", ErrChecksumMismatch, entry.Name, sha256Hex, entry.SHA256)
		}
		verifiedBy = "pinned-sha256"
	}
	return m.importVagrantBoxArchive(ctx, tmpBox, entry.Provider, ImportOptions{
		Name:        entry.Name,
		Arch:        entry.Arch,
		OSFamily:    entry.OSFamily,
		Firmware:    entry.Firmware,
		DiskBus:     entry.DiskBus,
		NICModel:    entry.NICModel,
		MachineType: entry.MachineType,
		VagrantBox:  true,
		SourceURL:   entry.URL,
		VerifiedBy:  verifiedBy,
	})
}

func selectVagrantProvider(doc vagrantCatalogDoc, tag, wantVer, wantProv, arch string) (string, vagrantProviderDoc, error) {
	if len(doc.Versions) == 0 {
		return "", vagrantProviderDoc{}, fmt.Errorf("box: Vagrant registry %s has no published versions", tag)
	}
	wantProv = strings.ToLower(strings.TrimSpace(wantProv))
	var providerOrder []string
	if wantProv != "" {
		providerOrder = []string{wantProv}
	} else {
		providerOrder = []string{"libvirt", "qemu", "virtualbox"}
	}

	candidates := make([]vagrantVersionDoc, 0, len(doc.Versions))
	for _, v := range doc.Versions {
		if wantVer != "" {
			if v.Version == wantVer {
				candidates = append(candidates, v)
			}
			continue
		}
		if v.Status == "" || v.Status == "active" {
			candidates = append(candidates, v)
		}
	}
	if len(candidates) == 0 {
		candidates = append(candidates, doc.Versions...)
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		return compareVersionStrings(candidates[i].Version, candidates[j].Version) < 0
	})

	for idx := len(candidates) - 1; idx >= 0; idx-- {
		v := candidates[idx]
		for _, pName := range providerOrder {
			if p, ok := matchProviderArch(v.Providers, tag, pName, arch); ok {
				return v.Version, p, nil
			}
		}
	}
	return "", vagrantProviderDoc{}, fmt.Errorf("box: no compatible provider (%s) for %s (%s)",
		strings.Join(providerOrder, "/"), tag, arch)
}

func matchProviderArch(provs []vagrantProviderDoc, tag, wantName, wantArch string) (vagrantProviderDoc, bool) {
	// Pass 1: exact architecture match.
	for _, p := range provs {
		if strings.ToLower(p.Name) != wantName {
			continue
		}
		normArch := normalizeArchName(p.Architecture)
		if normArch == wantArch {
			return p, true
		}
	}
	// Pass 2: empty/unknown provider architecture when single-arch or tag encodes arch.
	lowerTag := strings.ToLower(tag)
	tagIsARM := strings.Contains(lowerTag, "aarch64") || strings.Contains(lowerTag, "arm64")
	for _, p := range provs {
		if strings.ToLower(p.Name) != wantName {
			continue
		}
		normArch := normalizeArchName(p.Architecture)
		if normArch == "" {
			if (wantArch == "arm64" && tagIsARM) || (wantArch == "amd64" && !tagIsARM) {
				return p, true
			}
		}
	}
	return vagrantProviderDoc{}, false
}

func normalizeArchName(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "amd64", "x86_64", "x64":
		return "amd64"
	case "arm64", "aarch64", "a64":
		return "arm64"
	case "", "unknown", "null", "default":
		return ""
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func compareVersionStrings(a, b string) int {
	pa := splitVersionTokens(a)
	pb := splitVersionTokens(b)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, errA := strconv.Atoi(pa[i])
		nb, errB := strconv.Atoi(pb[i])
		if errA == nil && errB == nil {
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
			continue
		}
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func splitVersionTokens(v string) []string {
	var out []string
	last := 0
	for _, loc := range numSplitRe.FindAllStringIndex(v, -1) {
		if loc[0] > last {
			if s := strings.Trim(v[last:loc[0]], "._-"); s != "" {
				out = append(out, s)
			}
		}
		out = append(out, v[loc[0]:loc[1]])
		last = loc[1]
	}
	if last < len(v) {
		if s := strings.Trim(v[last:], "._-"); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (m *Manager) importVagrantBoxArchive(ctx context.Context, archivePath, hintProvider string, opts ImportOptions) (*Metadata, error) {
	boxDir := filepath.Join(m.BoxesDir, BoxSlug(opts.Name, opts.Arch))
	if err := os.MkdirAll(boxDir, 0o755); err != nil {
		return nil, err
	}
	stageDir := filepath.Join(boxDir, fmt.Sprintf("_unpack-%d", os.Getpid()))
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	m.Logf("==> box: Unpacking Vagrant .box archive for '%s' (%s)...", opts.Name, opts.Arch)
	extracted, err := extractTarArchive(ctx, archivePath, stageDir)
	if err != nil {
		return nil, err
	}

	provider := strings.ToLower(strings.TrimSpace(hintProvider))
	var metaDiskRel string
	for _, p := range extracted {
		if filepath.Base(p) == "metadata.json" {
			if raw, err := os.ReadFile(p); err == nil {
				var bm vagrantBoxMetaDoc
				if json.Unmarshal(raw, &bm) == nil {
					if provider == "" && bm.Provider != "" {
						provider = strings.ToLower(strings.TrimSpace(bm.Provider))
					}
					if len(bm.Disks) > 0 && bm.Disks[0].Path != "" {
						metaDiskRel = bm.Disks[0].Path
					}
				}
			}
		}
	}

	var ovfDiskHref, ovfBus, ovfNIC string
	for _, p := range extracted {
		if strings.HasSuffix(strings.ToLower(p), ".ovf") {
			if provider == "" {
				provider = "virtualbox"
			}
			ovfDiskHref, ovfBus, ovfNIC = inspectOVF(p)
			break
		}
	}

	var vfBus, vfNIC string
	for _, p := range extracted {
		if filepath.Base(p) == "Vagrantfile" {
			b, n := inspectEmbeddedVagrantfile(p)
			if vfBus == "" {
				vfBus = b
			}
			if vfNIC == "" {
				vfNIC = n
			}
		}
	}

	srcDisk := selectExtractedDisk(stageDir, extracted, metaDiskRel, ovfDiskHref)
	if srcDisk == "" {
		return nil, fmt.Errorf("box: no virtual disk (.img, .qcow2, .vmdk, .vdi) found inside %s", filepath.Base(archivePath))
	}

	diskBus := opts.DiskBus
	if diskBus == "" {
		switch {
		case vfBus != "":
			diskBus = vfBus
		case ovfBus != "":
			diskBus = ovfBus
		case provider == "virtualbox":
			diskBus = "sata"
		case opts.OSFamily == "freebsd" || opts.OSFamily == "dragonfly" || opts.OSFamily == "netbsd":
			diskBus = "lsi"
		}
	}

	nicModel := opts.NICModel
	if nicModel == "" {
		switch {
		case vfNIC != "":
			nicModel = vfNIC
		case ovfNIC != "":
			nicModel = ovfNIC
		case provider == "virtualbox":
			nicModel = "e1000"
		}
	}

	machineType := opts.MachineType
	if machineType == "" && opts.OSFamily == "plan9" {
		machineType = "pc"
	}

	dstDisk := filepath.Join(boxDir, "box.qcow2")
	tmpDisk := fmt.Sprintf("%s.part-%d", dstDisk, os.Getpid())
	defer func() { _ = os.Remove(tmpDisk) }()

	m.Logf("==> box: Converting %s -> box.qcow2 (provider=%s, bus=%s, nic=%s)...",
		filepath.Base(srcDisk), defaultStr(provider, "vagrant"), defaultStr(diskBus, "virtio"), defaultStr(nicModel, "virtio-net-pci"))
	digest, err := ensureQCOW2File(ctx, srcDisk, tmpDisk)
	if err != nil {
		return nil, err
	}
	if err := os.Rename(tmpDisk, dstDisk); err != nil {
		return nil, err
	}

	meta := &Metadata{
		Name:        opts.Name,
		Arch:        opts.Arch,
		OSFamily:    opts.OSFamily,
		Firmware:    opts.Firmware,
		DiskBus:     diskBus,
		NICModel:    nicModel,
		MachineType: machineType,
		VagrantBox:  true,
		Provider:    provider,
		DiskPath:    dstDisk,
		SHA256:      digest,
		SourceURL:   opts.SourceURL,
		VerifiedBy:  opts.VerifiedBy,
		CreatedAt:   time.Now().UTC(),
	}
	if err := writeMetadata(filepath.Join(boxDir, "metadata.json"), meta); err != nil {
		return nil, err
	}
	m.Logf("==> box: Imported '%s' (%s, %s, provider=%s, bus=%s, %s)",
		meta.Name, meta.Arch, meta.OSFamily, defaultStr(provider, "vagrant"), defaultStr(meta.DiskBus, "virtio"), meta.VerifiedBy)
	return meta, nil
}

func selectExtractedDisk(stageDir string, files []string, metaRel, ovfHref string) string {
	for _, hint := range []string{metaRel, ovfHref} {
		if hint == "" {
			continue
		}
		clean := filepath.Join(stageDir, filepath.FromSlash(strings.TrimPrefix(hint, "/")))
		if fi, err := os.Stat(clean); err == nil && !fi.IsDir() {
			return clean
		}
		base := filepath.Base(hint)
		for _, f := range files {
			if filepath.Base(f) == base {
				return f
			}
		}
	}

	// Fallback priority: box.img, box_0.img, *.qcow2, *.vmdk, *.vdi, *.img, *.raw
	var best string
	bestRank := 99
	var bestSize int64
	for _, f := range files {
		base := strings.ToLower(filepath.Base(f))
		rank := 99
		switch {
		case base == "box.img" || base == "box_0.img" || base == "box.qcow2":
			rank = 1
		case strings.HasSuffix(base, ".qcow2"):
			rank = 2
		case strings.HasSuffix(base, ".vmdk"):
			rank = 3
		case strings.HasSuffix(base, ".vdi"):
			rank = 4
		case strings.HasSuffix(base, ".img") || strings.HasSuffix(base, ".raw"):
			rank = 5
		default:
			continue
		}
		fi, err := os.Stat(f)
		if err != nil {
			continue
		}
		if rank < bestRank || (rank == bestRank && fi.Size() > bestSize) {
			best = f
			bestRank = rank
			bestSize = fi.Size()
		}
	}
	return best
}

func inspectEmbeddedVagrantfile(path string) (diskBus, nicModel string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", ""
	}
	text := string(raw)
	if m := vfDiskBusRe.FindStringSubmatch(text); m != nil {
		switch strings.ToLower(m[1]) {
		case "scsi":
			diskBus = "lsi"
		case "sata", "ide":
			diskBus = "sata"
		case "virtio":
			diskBus = "virtio"
		}
	}
	if m := vfNICModelRe.FindStringSubmatch(text); m != nil {
		switch strings.ToLower(m[1]) {
		case "e1000":
			nicModel = "e1000"
		case "e1000e":
			nicModel = "e1000e"
		case "rtl8139":
			nicModel = "rtl8139"
		case "virtio":
			nicModel = "virtio-net-pci"
		}
	}
	return diskBus, nicModel
}

func inspectOVF(path string) (primaryDiskHref, diskBus, nicModel string) {
	f, err := os.Open(path)
	if err != nil {
		return "", "sata", "e1000"
	}
	defer f.Close()

	dec := xml.NewDecoder(f)
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "File":
			if primaryDiskHref == "" {
				for _, a := range se.Attr {
					if a.Name.Local == "href" {
						low := strings.ToLower(a.Value)
						if strings.HasSuffix(low, ".vmdk") || strings.HasSuffix(low, ".vdi") ||
							strings.HasSuffix(low, ".qcow2") || strings.HasSuffix(low, ".img") {
							primaryDiskHref = a.Value
						}
					}
				}
			}
		case "StorageController":
			for _, a := range se.Attr {
				if a.Name.Local == "type" && diskBus == "" {
					switch strings.ToLower(a.Value) {
					case "ahci", "piix4", "piix3", "ich6":
						diskBus = "sata"
					case "lsilogic", "lsilogicsas", "buslogic":
						diskBus = "lsi"
					case "virtioscsi":
						diskBus = "scsi"
					case "nvme":
						diskBus = "nvme"
					}
				}
			}
		case "Adapter":
			isSlot0 := false
			adapterType := ""
			enabled := "true"
			for _, a := range se.Attr {
				switch a.Name.Local {
				case "slot":
					if a.Value == "0" {
						isSlot0 = true
					}
				case "enabled":
					enabled = strings.ToLower(a.Value)
				case "type":
					adapterType = strings.ToLower(a.Value)
				}
			}
			if isSlot0 && enabled != "false" && nicModel == "" {
				switch {
				case strings.Contains(adapterType, "virtio"):
					nicModel = "virtio-net-pci"
				case strings.Contains(adapterType, "8254") || strings.Contains(adapterType, "e1000"):
					nicModel = "e1000"
				}
			}
		case "ResourceSubType":
			var val string
			if err := dec.DecodeElement(&val, &se); err == nil {
				low := strings.ToLower(strings.TrimSpace(val))
				switch {
				case low == "ahci" && diskBus == "":
					diskBus = "sata"
				case strings.Contains(low, "lsilogic") && diskBus == "":
					diskBus = "lsi"
				case low == "virtioscsi" && diskBus == "":
					diskBus = "scsi"
				case (strings.Contains(low, "e1000") || strings.Contains(low, "8254")) && nicModel == "":
					nicModel = "e1000"
				case low == "virtio" && nicModel == "":
					nicModel = "virtio-net-pci"
				}
			}
		}
	}
	if diskBus == "" {
		diskBus = "sata"
	}
	if nicModel == "" {
		nicModel = "e1000"
	}
	return primaryDiskHref, diskBus, nicModel
}

func looksLikeTarBoxArchive(path string) (bool, error) {
	if strings.HasSuffix(strings.ToLower(path), ".box") {
		return true, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	var hdr [512]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return false, err
	}
	// qcow2 magic "QFI\xfb" is a direct disk image, not a tar archive.
	if n >= 4 && hdr[0] == 'Q' && hdr[1] == 'F' && hdr[2] == 'I' && hdr[3] == 0xfb {
		return false, nil
	}
	// POSIX ustar magic at offset 257.
	if n >= 263 && string(hdr[257:262]) == "ustar" {
		return true, nil
	}
	return false, nil
}

func extractTarArchive(ctx context.Context, archivePath, destDir string) ([]string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var magic [6]byte
	n, _ := io.ReadFull(f, magic[:])
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}

	var stream io.Reader = f
	var closers []io.Closer
	var helperCmd *exec.Cmd

	switch {
	case n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b:
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, fmt.Errorf("box: gzip open %s: %w", filepath.Base(archivePath), err)
		}
		closers = append(closers, gz)
		stream = gz
	case n >= 3 && magic[0] == 'B' && magic[1] == 'Z' && magic[2] == 'h':
		stream = bzip2.NewReader(f)
	case n >= 6 && bytes.Equal(magic[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		helperCmd = exec.CommandContext(ctx, "xz", "-dc", archivePath)
	case n >= 4 && bytes.Equal(magic[:4], []byte{0x28, 0xb5, 0x2f, 0xfd}):
		helperCmd = exec.CommandContext(ctx, "zstd", "-dc", archivePath)
	}

	if helperCmd != nil {
		outPipe, err := helperCmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := helperCmd.Start(); err != nil {
			return nil, err
		}
		stream = outPipe
	}
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
		if helperCmd != nil && helperCmd.Process != nil {
			_ = helperCmd.Wait()
		}
	}()

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(stream)
	var files []string

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("box: read .box tar entry: %w", err)
		}
		cleanRel := filepath.Clean(filepath.FromSlash(hdr.Name))
		if cleanRel == "." || cleanRel == "" {
			continue
		}
		target := filepath.Join(absDest, cleanRel)
		if !strings.HasPrefix(target, absDest+string(os.PathSeparator)) {
			return nil, fmt.Errorf("box: unsafe relative path %q in .box archive", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
			if err != nil {
				return nil, err
			}
			_, cErr := io.Copy(out, tr)
			clErr := out.Close()
			if cErr != nil {
				return nil, cErr
			}
			if clErr != nil {
				return nil, clErr
			}
			files = append(files, target)
		}
	}
	return files, nil
}

func ensureQCOW2File(ctx context.Context, srcPath, dstPath string) (string, error) {
	isQCOW2, err := hasQCOW2Magic(srcPath)
	if err != nil {
		return "", err
	}
	if isQCOW2 || strings.HasSuffix(strings.ToLower(srcPath), ".qcow2") {
		return copyAndHashSHA256(srcPath, dstPath)
	}
	qemuImg := os.Getenv("GORGON_QEMU_IMG")
	if qemuImg == "" {
		qemuImg = "qemu-img"
	}
	out, err := exec.CommandContext(ctx, qemuImg, "convert", "-O", "qcow2", srcPath, dstPath).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("box: qemu-img convert %s -> qcow2: %w (%s)",
			filepath.Base(srcPath), err, strings.TrimSpace(string(out)))
	}
	return signify.FileSHA256(dstPath)
}

func hasQCOW2Magic(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, err
	}
	return hdr[0] == 'Q' && hdr[1] == 'F' && hdr[2] == 'I' && hdr[3] == 0xfb, nil
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
