package box

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aladrin/gorgon/internal/config"
	"github.com/aladrin/gorgon/internal/signify"
)

var (
	ErrChecksumMismatch = errors.New("box: image digest mismatch")
	ErrBoxNotFound      = errors.New("box: cached box not found")

	bsdSumRe  = regexp.MustCompile(`^(SHA256|SHA512)\s+\(([^)]+)\)\s*=\s*([0-9a-fA-F]{64}|[0-9a-fA-F]{128})$`)
	gnuSumRe  = regexp.MustCompile(`^([0-9a-fA-F]{64}|[0-9a-fA-F]{128})\s+\*?(\S+)$`)
	bareSumRe = regexp.MustCompile(`^([0-9a-fA-F]{64}|[0-9a-fA-F]{128})$`)
)

// Metadata describes a cached golden base image inside $GORGON_HOME/boxes/<slug>/metadata.json.
type Metadata struct {
	Name        string    `json:"name"`
	Arch        string    `json:"arch"`
	OSFamily    string    `json:"os_family"`
	InitSystem  string    `json:"init_system,omitempty"`
	Firmware    string    `json:"firmware"`
	DiskBus     string    `json:"disk_bus,omitempty"`
	NICModel    string    `json:"nic_model,omitempty"`
	MachineType string    `json:"machine_type,omitempty"`
	SSHUser     string    `json:"ssh_user,omitempty"`
	VagrantBox  bool      `json:"vagrant_box,omitempty"`
	Provider    string    `json:"provider,omitempty"`
	DiskPath    string    `json:"disk_path"`
	SHA256      string    `json:"sha256"`
	SourceURL   string    `json:"source_url,omitempty"`
	VerifiedBy  string    `json:"verified_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// ImportOptions configures local file or .box archive imports into $GORGON_HOME/boxes.
type ImportOptions struct {
	Name        string
	Arch        string
	OSFamily    string
	Firmware    string
	DiskBus     string
	NICModel    string
	MachineType string
	VagrantBox  bool
	SourceURL   string
	VerifiedBy  string
}

// Manager manages golden qcow2 base images and SSH lab keypairs under $GORGON_HOME.
type Manager struct {
	BoxesDir       string
	KeysDir        string
	VagrantAPIBase string
	HTTPClient     *http.Client
	MaxRetries     int
	Logf           func(format string, args ...any)
}

// NewManager creates a box Manager rooted at boxesDir and keysDir using an HTTP/1.1 streaming transport
// to avoid CDN HTTP/2 stream flow-control resets during multi-hundred-MB qcow2 transfers.
func NewManager(boxesDir, keysDir string, logf func(string, ...any)) *Manager {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	apiBase := strings.TrimRight(strings.TrimSpace(os.Getenv("GORGON_VAGRANT_API")), "/")
	if apiBase == "" {
		apiBase = "https://vagrantcloud.com"
	}
	return &Manager{
		BoxesDir:       boxesDir,
		KeysDir:        keysDir,
		VagrantAPIBase: apiBase,
		HTTPClient: &http.Client{
			Transport: tr,
		},
		MaxRetries: 4,
		Logf:       logf,
	}
}

// EnsureLabKeyPair loads or creates $GORGON_HOME/keys/id_ed25519 (+ .pub) using OpenSSH ssh-keygen.
func (m *Manager) EnsureLabKeyPair() (privPath string, pubKey string, err error) {
	if err := os.MkdirAll(m.KeysDir, 0o700); err != nil {
		return "", "", err
	}
	privPath = filepath.Join(m.KeysDir, "id_ed25519")
	pubPath := privPath + ".pub"

	if _, err := os.Stat(privPath); err == nil {
		if rawPub, err := os.ReadFile(pubPath); err == nil && len(bytes.TrimSpace(rawPub)) > 0 {
			_ = os.Chmod(privPath, 0o600)
			return privPath, strings.TrimSpace(string(rawPub)), nil
		}
	}

	_ = os.Remove(privPath)
	_ = os.Remove(pubPath)
	cmd := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "gorgon-lab", "-f", privPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("box: ssh-keygen failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if err := os.Chmod(privPath, 0o600); err != nil {
		return "", "", err
	}
	rawPub, err := os.ReadFile(pubPath)
	if err != nil {
		return "", "", err
	}
	return privPath, strings.TrimSpace(string(rawPub)), nil
}

// BootstrapKeyPaths returns available fallback SSH private keys (such as Vagrant insecure keys copied into $GORGON_HOME/keys)
// used strictly on first boot of imported Vagrant boxes to rotate in $GORGON_HOME/keys/id_ed25519.pub.
func (m *Manager) BootstrapKeyPaths() []string {
	var candidates []string
	if envKey := strings.TrimSpace(os.Getenv("GORGON_BOOTSTRAP_KEY")); envKey != "" {
		candidates = append(candidates, envKey)
	}
	if entries, err := os.ReadDir(m.KeysDir); err == nil {
		for _, ent := range entries {
			name := ent.Name()
			if ent.IsDir() || strings.HasSuffix(name, ".pub") || name == "id_ed25519" {
				continue
			}
			if strings.HasPrefix(name, "vagrant_") || strings.HasPrefix(name, "bootstrap_") || strings.Contains(name, "insecure") {
				candidates = append(candidates, filepath.Join(m.KeysDir, name))
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, ".vagrant.d", "insecure_private_key"),
			filepath.Join(home, ".vagrant.d", "insecure_private_keys", "vagrant.key.ed25519"),
			filepath.Join(home, ".vagrant.d", "insecure_private_keys", "vagrant.key.rsa"),
		)
	}

	var out []string
	seen := make(map[string]bool, len(candidates))
	for _, p := range candidates {
		if seen[p] {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Size() > 0 {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// BoxSlug converts (name, arch) into a filesystem-safe directory name.
func BoxSlug(name, arch string) string {
	canon := CanonicalName(name)
	if strings.TrimSpace(arch) == "" {
		arch = "amd64"
	}
	s := strings.ReplaceAll(canon, "/", "-VAGRANTSLASH-")
	s = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '-'
	}, s)
	return fmt.Sprintf("%s-%s", s, arch)
}

// Inspect returns cached Metadata for (name, arch), or ErrBoxNotFound if not yet downloaded/baked.
func (m *Manager) Inspect(name, arch string) (*Metadata, error) {
	dir := filepath.Join(m.BoxesDir, BoxSlug(name, arch))
	metaPath := filepath.Join(dir, "metadata.json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrBoxNotFound
		}
		return nil, err
	}
	var meta Metadata
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	meta.DiskPath = filepath.Join(dir, "box.qcow2")
	if _, err := os.Stat(meta.DiskPath); err != nil {
		return nil, ErrBoxNotFound
	}
	return &meta, nil
}

// List returns all cached boxes sorted by (Name, Arch).
func (m *Manager) List() ([]Metadata, error) {
	entries, err := os.ReadDir(m.BoxesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Metadata
	for _, ent := range entries {
		if !ent.IsDir() || strings.HasPrefix(ent.Name(), "_") {
			continue
		}
		metaPath := filepath.Join(m.BoxesDir, ent.Name(), "metadata.json")
		diskPath := filepath.Join(m.BoxesDir, ent.Name(), "box.qcow2")
		raw, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		if _, err := os.Stat(diskPath); err != nil {
			continue
		}
		var meta Metadata
		if json.Unmarshal(raw, &meta) == nil {
			meta.DiskPath = diskPath
			out = append(out, meta)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Arch < out[j].Arch
	})
	return out, nil
}

// Remove deletes a cached box directory.
func (m *Manager) Remove(name, arch string) error {
	if _, err := m.Inspect(name, arch); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(m.BoxesDir, BoxSlug(name, arch)))
}

// AddLocal imports an existing local disk or .box archive into the box cache.
func (m *Manager) AddLocal(name, arch, osFamily, firmware, srcPath string) (*Metadata, error) {
	return m.AddFileWithOptions(context.Background(), srcPath, ImportOptions{
		Name:     name,
		Arch:     arch,
		OSFamily: osFamily,
		Firmware: firmware,
	})
}

// Ensure returns cached Metadata for (name, arch), downloading or baking from vendor upstream if missing.
func (m *Manager) Ensure(ctx context.Context, name, arch string, custom map[string]config.BoxSpec) (*Metadata, error) {
	canon := CanonicalName(name)
	if meta, err := m.Inspect(canon, arch); err == nil {
		return meta, nil
	}

	entry, err := ResolveCatalogEntry(name, arch, custom)
	if err != nil {
		return nil, err
	}

	if strings.HasPrefix(entry.URL, "file://") {
		localPath := strings.TrimPrefix(entry.URL, "file://")
		if entry.SHA256 != "" {
			got, err := signify.FileSHA256(localPath)
			if err != nil {
				return nil, err
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(entry.SHA256))) != 1 {
				return nil, fmt.Errorf("%w: %s got %s, want %s", ErrChecksumMismatch, localPath, got, entry.SHA256)
			}
		}
		return m.AddFileWithOptions(ctx, localPath, ImportOptions{
			Name:        entry.Name,
			Arch:        entry.Arch,
			OSFamily:    entry.OSFamily,
			Firmware:    entry.Firmware,
			DiskBus:     entry.DiskBus,
			NICModel:    entry.NICModel,
			MachineType: entry.MachineType,
		})
	}

	switch entry.Format {
	case "devuan-autoinstall":
		return m.bakeDevuan(ctx, entry)
	case "openbsd-autoinstall":
		return m.bakeOpenBSD(ctx, entry)
	case "vagrant-cloud":
		tag := strings.TrimPrefix(entry.URL, "vagrant://")
		return m.AddVagrantCloud(ctx, VagrantPullOptions{
			Tag:         tag,
			AliasName:   entry.Name,
			Arch:        entry.Arch,
			Provider:    entry.Provider,
			OSFamily:    entry.OSFamily,
			Firmware:    entry.Firmware,
			DiskBus:     entry.DiskBus,
			NICModel:    entry.NICModel,
			MachineType: entry.MachineType,
		})
	case "vagrant-box":
		return m.pullRemoteVagrantBox(ctx, entry)
	default:
		return m.pullCloudQCOW2(ctx, entry)
	}
}

func (m *Manager) pullCloudQCOW2(ctx context.Context, entry CatalogEntry) (*Metadata, error) {
	dir := filepath.Join(m.BoxesDir, BoxSlug(entry.Name, entry.Arch))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}

	u, err := url.Parse(entry.URL)
	if err != nil {
		return nil, err
	}
	remoteBase := path.Base(u.Path)

	wantAlgo := ""
	wantHex := ""
	verifiedBy := "unverified"

	if entry.SHA256 != "" {
		wantAlgo = "sha256"
		wantHex = strings.ToLower(entry.SHA256)
		verifiedBy = "pinned-sha256"
	} else if entry.ChecksumURL != "" {
		m.Logf("==> box: Fetching upstream checksum manifest %s...", entry.ChecksumURL)
		rawManifest, err := m.fetchSmallBytes(ctx, entry.ChecksumURL)
		if err != nil {
			return nil, fmt.Errorf("box: fetch checksum manifest: %w", err)
		}
		algo, digest, err := LookupChecksum(rawManifest, remoteBase)
		if err != nil {
			return nil, err
		}
		wantAlgo = algo
		wantHex = digest
		verifiedBy = "upstream-" + algo
	}

	dstDisk := filepath.Join(dir, "box.qcow2")
	dlTmp := fmt.Sprintf("%s.dl-%d", dstDisk, os.Getpid())
	defer func() { _ = os.Remove(dlTmp) }()

	m.Logf("==> box: Downloading %s (%s) from %s...", entry.Name, entry.Arch, entry.URL)
	sha256Hex, sha512Hex, err := m.downloadAndHash(ctx, entry.URL, dlTmp)
	if err != nil {
		return nil, err
	}

	switch wantAlgo {
	case "sha256":
		if subtle.ConstantTimeCompare([]byte(sha256Hex), []byte(wantHex)) != 1 {
			return nil, fmt.Errorf("%w: %s sha256 got %s, want %s", ErrChecksumMismatch, remoteBase, sha256Hex, wantHex)
		}
	case "sha512":
		if subtle.ConstantTimeCompare([]byte(sha512Hex), []byte(wantHex)) != 1 {
			return nil, fmt.Errorf("%w: %s sha512 got %s, want %s", ErrChecksumMismatch, remoteBase, sha512Hex, wantHex)
		}
	}

	lowerBase := strings.ToLower(remoteBase)
	finalDigest := sha256Hex
	if strings.HasSuffix(lowerBase, ".xz") || strings.HasSuffix(lowerBase, ".gz") ||
		strings.HasSuffix(lowerBase, ".bz2") || strings.HasSuffix(lowerBase, ".zst") {
		rawTmp := fmt.Sprintf("%s.raw-%d", dstDisk, os.Getpid())
		defer func() { _ = os.Remove(rawTmp) }()
		if err := decompressSingleStream(ctx, dlTmp, rawTmp, lowerBase); err != nil {
			return nil, err
		}
		_ = os.Remove(dlTmp)
		convTmp := fmt.Sprintf("%s.part-%d", dstDisk, os.Getpid())
		defer func() { _ = os.Remove(convTmp) }()
		finalDigest, err = ensureQCOW2File(ctx, rawTmp, convTmp)
		if err != nil {
			return nil, err
		}
		if err := os.Rename(convTmp, dstDisk); err != nil {
			return nil, err
		}
	} else {
		if err := os.Rename(dlTmp, dstDisk); err != nil {
			return nil, err
		}
	}

	meta := &Metadata{
		Name:        entry.Name,
		Arch:        entry.Arch,
		OSFamily:    entry.OSFamily,
		Firmware:    entry.Firmware,
		DiskBus:     entry.DiskBus,
		NICModel:    entry.NICModel,
		MachineType: entry.MachineType,
		DiskPath:    dstDisk,
		SHA256:      finalDigest,
		SourceURL:   entry.URL,
		VerifiedBy:  verifiedBy,
		CreatedAt:   time.Now().UTC(),
	}
	if err := writeMetadata(filepath.Join(dir, "metadata.json"), meta); err != nil {
		return nil, err
	}
	m.Logf("==> box: Successfully added '%s' (%s, %s)", entry.Name, entry.Arch, verifiedBy)
	return meta, nil
}

func decompressSingleStream(ctx context.Context, srcPath, dstPath, lowerName string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if out != nil {
			_ = out.Close()
		}
	}()

	switch {
	case strings.HasSuffix(lowerName, ".gz"):
		gz, err := gzip.NewReader(in)
		if err != nil {
			return err
		}
		defer gz.Close()
		if _, err := io.Copy(out, gz); err != nil {
			return err
		}
	case strings.HasSuffix(lowerName, ".bz2"):
		if _, err := io.Copy(out, bzip2.NewReader(in)); err != nil {
			return err
		}
	case strings.HasSuffix(lowerName, ".xz"):
		cmd := exec.CommandContext(ctx, "xz", "-dc", srcPath)
		cmd.Stdout = out
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("box: xz -dc failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
		}
	case strings.HasSuffix(lowerName, ".zst"):
		cmd := exec.CommandContext(ctx, "zstd", "-dc", srcPath)
		cmd.Stdout = out
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("box: zstd -dc failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
		}
	default:
		return fmt.Errorf("box: unsupported compressed stream %q", lowerName)
	}

	err = out.Close()
	out = nil
	return err
}

// LookupChecksum extracts the expected sha256 or sha512 hex digest for targetFilename from BSD, GNU, or single-hash sidecar manifests.
func LookupChecksum(manifest []byte, targetFilename string) (algo string, hexDigest string, err error) {
	sc := bufio.NewScanner(bytes.NewReader(manifest))
	var bareCandidate string
	nonEmptyLines := 0

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		nonEmptyLines++
		if m := bsdSumRe.FindStringSubmatch(line); m != nil {
			if m[2] == targetFilename || path.Base(m[2]) == targetFilename {
				return strings.ToLower(m[1]), strings.ToLower(m[3]), nil
			}
			continue
		}
		if m := gnuSumRe.FindStringSubmatch(line); m != nil {
			cand := strings.TrimPrefix(m[2], "./")
			if cand == targetFilename || path.Base(cand) == targetFilename {
				if len(m[1]) == 128 {
					return "sha512", strings.ToLower(m[1]), nil
				}
				return "sha256", strings.ToLower(m[1]), nil
			}
			continue
		}
		if m := bareSumRe.FindStringSubmatch(line); m != nil {
			bareCandidate = strings.ToLower(m[1])
		}
	}
	if err := sc.Err(); err != nil {
		return "", "", err
	}
	if nonEmptyLines == 1 && bareCandidate != "" {
		if len(bareCandidate) == 128 {
			return "sha512", bareCandidate, nil
		}
		return "sha256", bareCandidate, nil
	}
	return "", "", fmt.Errorf("box: filename %q not found in checksum manifest", targetFilename)
}

func (m *Manager) fetchSmallBytes(ctx context.Context, rawURL string) ([]byte, error) {
	cCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(cCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Vagrant/2.4.3 (+gorgon)")
	resp, err := m.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
}

func (m *Manager) downloadAndHash(ctx context.Context, rawURL, dstPath string) (sha256Hex, sha512Hex string, err error) {
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o644)
	if err != nil {
		return "", "", err
	}
	defer func() {
		if out != nil {
			_ = out.Close()
		}
	}()

	retries := m.MaxRetries
	if retries <= 0 {
		retries = 4
	}

	var lastErr error
	for attempt := 0; attempt < retries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", "", ctx.Err()
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			}
		}

		st, sErr := out.Stat()
		if sErr != nil {
			return "", "", sErr
		}
		offset := st.Size()

		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if rErr != nil {
			return "", "", rErr
		}
		req.Header.Set("User-Agent", "Vagrant/2.4.3 (+gorgon)")
		if offset > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
			m.Logf("==> box: Resuming download at byte %d (attempt %d/%d)...", offset, attempt+1, retries)
		}

		resp, dErr := m.HTTPClient.Do(req)
		if dErr != nil {
			lastErr = dErr
			continue
		}

		var copyErr error
		switch {
		case offset > 0 && resp.StatusCode == http.StatusPartialContent:
			if _, copyErr = out.Seek(offset, io.SeekStart); copyErr == nil {
				_, copyErr = io.Copy(out, resp.Body)
			}
		case resp.StatusCode == http.StatusOK:
			if _, copyErr = out.Seek(0, io.SeekStart); copyErr == nil {
				if copyErr = out.Truncate(0); copyErr == nil {
					_, copyErr = io.Copy(out, resp.Body)
				}
			}
		default:
			_ = resp.Body.Close()
			return "", "", fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, rawURL)
		}
		_ = resp.Body.Close()

		if copyErr != nil {
			lastErr = copyErr
			continue
		}

		if err := out.Sync(); err != nil {
			return "", "", err
		}
		if _, err := out.Seek(0, io.SeekStart); err != nil {
			return "", "", err
		}
		h256 := sha256.New()
		h512 := sha512.New()
		if _, err := io.Copy(io.MultiWriter(h256, h512), out); err != nil {
			return "", "", err
		}
		if err := out.Close(); err != nil {
			return "", "", err
		}
		out = nil
		return hex.EncodeToString(h256.Sum(nil)), hex.EncodeToString(h512.Sum(nil)), nil
	}
	return "", "", fmt.Errorf("box: download %s failed after %d attempts: %w", rawURL, retries, lastErr)
}

func copyAndHashSHA256(srcPath, dstPath string) (string, error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer in.Close()

	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), in); err != nil {
		_ = out.Close()
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeMetadata(path string, meta *Metadata) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp-%d", path, os.Getpid())
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
