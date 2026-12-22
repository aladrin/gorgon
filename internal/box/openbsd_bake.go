package box

import (
	"bytes"
	"context"
	"crypto/subtle"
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
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/aladrin/gorgon/internal/signify"
)

// OpenBSD80BaseSignifyPub is the official OpenBSD 8.0 release base signify(1) public key.
const OpenBSD80BaseSignifyPub = "untrusted comment: openbsd 8.0 base public key\nRWSMSt0erHTctUxq2JDAgQRo64ztikp8JvQeiSPte3NZ0Geou0TkTEiE\n"

// BuildOpenBSDInstallConf renders an unattended OpenBSD 8.0 autoinstall(8) response file.
func BuildOpenBSDInstallConf(hostname, pubKey string) string {
	if strings.TrimSpace(hostname) == "" {
		hostname = "openbsd"
	}
	return fmt.Sprintf(`System hostname = %s
Network interface to configure = vio0
IPv4 address for vio0 = autoconf
IPv6 address for vio0 = none
Network interface to configure = done
DNS domain name = gorgon.local
DNS nameservers = 10.0.2.3
Password for root = *************
Public ssh key for root = %s
Start sshd(8) by default = yes
Do you expect to run the X Window System = no
Change the default console to com0 = yes
Which speed should com0 use = 115200
Setup a user = vagrant
Full name for user vagrant = Gorgon Lab User
Password for user = *************
Public ssh key for user = %s
Allow root ssh login = prohibit-password
What timezone are you in = UTC
Which disk is the root disk = sd0
Encrypt the root disk = no
Use (W)hole disk MBR, whole disk (G)PT or (E)dit = whole
Use (A)uto layout, (E)dit auto layout, or create (C)ustom layout = auto
Which disk do you wish to initialize = done
Location of sets = disk
Is the disk partition already mounted = no
Which disk contains the install media = sd1
partition has the install sets = a
Pathname to the sets = 8.0/amd64
Set name(s) = -game*
Set name(s) = -x*
Set name(s) = done
Directory does not contain SHA256.sig. Continue without verification = yes
Location of sets = done
Time appears wrong = yes
Exit to (S)hell, (H)alt or (R)eboot = reboot
`, hostname, pubKey, pubKey)
}

func (m *Manager) bakeOpenBSD(ctx context.Context, entry CatalogEntry) (*Metadata, error) {
	privKeyPath, pubKey, err := m.EnsureLabKeyPair()
	if err != nil {
		return nil, err
	}

	dlDir := filepath.Join(m.BoxesDir, "_downloads")
	if err := os.MkdirAll(dlDir, 0o755); err != nil {
		return nil, err
	}

	u, err := url.Parse(entry.URL)
	if err != nil {
		return nil, err
	}
	imgName := path.Base(u.Path)
	imgPath := filepath.Join(dlDir, imgName)

	verifiedBy, imgSHA256, err := m.ensureOpenBSDInstallMedia(ctx, entry, imgPath, imgName)
	if err != nil {
		return nil, err
	}

	boxDir := filepath.Join(m.BoxesDir, BoxSlug(entry.Name, entry.Arch))
	if err := os.MkdirAll(boxDir, 0o755); err != nil {
		return nil, err
	}
	workDisk := filepath.Join(boxDir, fmt.Sprintf("bake-%d.qcow2", os.Getpid()))
	instOverlay := filepath.Join(boxDir, fmt.Sprintf("inst-%d.qcow2", os.Getpid()))
	defer func() {
		_ = os.Remove(workDisk)
		_ = os.Remove(instOverlay)
	}()

	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", workDisk, "16G").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("box: qemu-img create bake target: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", "-F", "raw", "-b", imgPath, instOverlay).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("box: qemu-img create install overlay: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	// Serve install.conf on an ephemeral loopback HTTP listener reachable from guest SLIRP as 10.0.2.2:<port>.
	installConf := BuildOpenBSDInstallConf("openbsd", pubKey)
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, installConf)
	})
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer func() { _ = httpSrv.Close() }()

	respURL := fmt.Sprintf("http://10.0.2.2:%d/install.conf", httpPort)
	accel, cpuArg := detectBakeAccel()

	m.Logf("==> box: Running unattended OpenBSD 8.0 autoinstall(8) (%s)...", accel)
	args := []string{
		"-machine", "q35",
		"-accel", accel,
		"-cpu", cpuArg,
		"-m", "1024",
		"-smp", "2",
		"-nographic",
		"-monitor", "none",
		"-no-reboot",
		"-drive", fmt.Sprintf("file=%s,if=none,id=hd0,format=qcow2,cache=writeback", workDisk),
		"-device", "virtio-blk-pci,drive=hd0,bootindex=2",
		"-drive", fmt.Sprintf("file=%s,if=none,id=inst0,format=qcow2,cache=writeback", instOverlay),
		"-device", "virtio-blk-pci,drive=inst0,bootindex=1",
		"-netdev", "user,id=net0,domainname=gorgon.local",
		"-device", "virtio-net-pci,netdev=net0",
	}

	bakeCtx, cancel := context.WithTimeout(ctx, 12*time.Minute)
	err = runOpenBSDSerialAutoinstall(bakeCtx, "qemu-system-x86_64", args, respURL, filepath.Join(boxDir, "autoinstall.log"))
	cancel()
	if err != nil {
		return nil, err
	}

	// Pass 2: Boot baked disk once to configure /etc/doas.conf, /etc/installurl, and clear baked SSH host keys.
	m.Logf("==> box: Finalizing OpenBSD 8.0 base image (/etc/doas.conf & unique host-key reset)...")
	if err := finalizeOpenBSDBase(ctx, workDisk, privKeyPath, accel, cpuArg); err != nil {
		return nil, err
	}

	dstDisk := filepath.Join(boxDir, "box.qcow2")
	if err := os.Rename(workDisk, dstDisk); err != nil {
		return nil, err
	}
	diskSum, err := signify.FileSHA256(dstDisk)
	if err != nil {
		return nil, err
	}

	meta := &Metadata{
		Name:       entry.Name,
		Arch:       entry.Arch,
		OSFamily:   "openbsd",
		Firmware:   "bios",
		DiskPath:   dstDisk,
		SHA256:     diskSum,
		SourceURL:  fmt.Sprintf("%s (media sha256=%s)", entry.URL, imgSHA256),
		VerifiedBy: verifiedBy,
		CreatedAt:  time.Now().UTC(),
	}
	if err := writeMetadata(filepath.Join(boxDir, "metadata.json"), meta); err != nil {
		return nil, err
	}
	m.Logf("==> box: OpenBSD 8.0 golden image ready (%s, %s)", dstDisk, verifiedBy)
	return meta, nil
}

func (m *Manager) ensureOpenBSDInstallMedia(ctx context.Context, entry CatalogEntry, imgPath, imgName string) (verifiedBy, digest string, err error) {
	sigPub, err := m.resolveOpenBSDSignifyKey(entry)
	if err != nil {
		return "", "", err
	}
	var sigBytes []byte
	if entry.SignifySigURL != "" {
		sigBytes, err = m.fetchSmallBytes(ctx, entry.SignifySigURL)
		if err != nil {
			return "", "", fmt.Errorf("box: fetch OpenBSD SHA256.sig: %w", err)
		}
	}

	verifyMedia := func(path string) (string, string, error) {
		if entry.SHA256 != "" {
			got, err := signify.FileSHA256(path)
			if err != nil {
				return "", "", err
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(entry.SHA256)) != 1 {
				return "", "", fmt.Errorf("%w: %s got %s, want %s", ErrChecksumMismatch, imgName, got, entry.SHA256)
			}
			return "pinned-sha256", got, nil
		}
		if sigPub != nil && len(sigBytes) > 0 {
			got, err := signify.VerifyFileNamed(path, imgName, sigBytes, sigPub)
			if err != nil {
				return "", "", err
			}
			return "signify-ed25519", got, nil
		}
		if len(sigBytes) > 0 {
			_, wantHex, err := LookupChecksum(sigBytes, imgName)
			if err != nil {
				return "", "", err
			}
			got, err := signify.FileSHA256(path)
			if err != nil {
				return "", "", err
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(wantHex)) != 1 {
				return "", "", fmt.Errorf("%w: %s got %s, want %s", ErrChecksumMismatch, imgName, got, wantHex)
			}
			return "https-sha256-sig", got, nil
		}
		got, err := signify.FileSHA256(path)
		return "sha256", got, err
	}

	if _, statErr := os.Stat(imgPath); statErr == nil {
		if vb, dg, vErr := verifyMedia(imgPath); vErr == nil {
			m.Logf("==> box: Reusing verified %s (%s)", imgName, vb)
			return vb, dg, nil
		}
	}

	tmpPath := fmt.Sprintf("%s.part-%d", imgPath, os.Getpid())
	defer func() { _ = os.Remove(tmpPath) }()

	m.Logf("==> box: Downloading OpenBSD installer %s...", entry.URL)
	if _, _, err := m.downloadAndHash(ctx, entry.URL, tmpPath); err != nil {
		return "", "", err
	}
	vb, dg, err := verifyMedia(tmpPath)
	if err != nil {
		return "", "", err
	}
	if err := os.Rename(tmpPath, imgPath); err != nil {
		return "", "", err
	}
	return vb, dg, nil
}

func (m *Manager) resolveOpenBSDSignifyKey(entry CatalogEntry) (*signify.PublicKey, error) {
	candidates := []string{
		entry.SignifyPub,
		os.Getenv("GORGON_OPENBSD_SIGNIFY_PUB"),
		filepath.Join(m.KeysDir, "openbsd-80-base.pub"),
		"/etc/signify/openbsd-80-base.pub",
	}
	for _, p := range candidates {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return signify.LoadPublicKeyFile(p)
		}
	}
	if CanonicalName(entry.Name) == "openbsd/8.0" {
		return signify.ParsePublicKey([]byte(OpenBSD80BaseSignifyPub))
	}
	return nil, nil
}

func runOpenBSDSerialAutoinstall(ctx context.Context, qemuBin string, args []string, respURL, logPath string) error {
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer logFile.Close()

	cmd := exec.CommandContext(ctx, qemuBin, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = logFile

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("box: start %s for OpenBSD autoinstall: %w", qemuBin, err)
	}

	const (
		stageWaitBoot1 = iota
		stageWaitBoot2
		stageWaitSerialBootPrompt
		stageWaitInstallMenu
		stageWaitRespLocation
		stageWaitFinish
	)

	var (
		mu          sync.Mutex
		sawDone     bool
		abortReason string
	)

	doneRead := make(chan error, 1)
	go func() {
		buf := make([]byte, 1024)
		var stageBuf []byte
		stage := stageWaitBoot1
		bootRetries := 0

		for {
			n, rErr := stdout.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				_, _ = logFile.Write(chunk)
				stageBuf = append(stageBuf, chunk...)

				for {
					progressed := false
					switch stage {
					case stageWaitBoot1:
						if idx := bytes.Index(stageBuf, []byte("boot>")); idx >= 0 {
							stageBuf = stageBuf[idx+len("boot>"):]
							stage = stageWaitBoot2
							_, _ = io.WriteString(stdin, "stty com0 115200\n")
							progressed = true
						}

					case stageWaitBoot2:
						if idx := bytes.Index(stageBuf, []byte("boot>")); idx >= 0 {
							stageBuf = stageBuf[idx+len("boot>"):]
							stage = stageWaitSerialBootPrompt
							_, _ = io.WriteString(stdin, "set tty com0\n")
							progressed = true
						}

					case stageWaitSerialBootPrompt:
						if bIdx := bytes.Index(stageBuf, []byte("OpenBSD/")); bIdx >= 0 {
							if pIdx := bytes.Index(stageBuf[bIdx:], []byte("boot>")); pIdx >= 0 {
								stageBuf = stageBuf[bIdx+pIdx+len("boot>"):]
								stage = stageWaitInstallMenu
								time.Sleep(100 * time.Millisecond)
								_, _ = io.WriteString(stdin, "\n")
								progressed = true
							}
						}

					case stageWaitInstallMenu:
						const menuPrompt = "(I)nstall, (U)pgrade, (A)utoinstall or (S)hell?"
						if idx := bytes.Index(stageBuf, []byte(menuPrompt)); idx >= 0 {
							stageBuf = stageBuf[idx+len(menuPrompt):]
							stage = stageWaitRespLocation
							time.Sleep(50 * time.Millisecond)
							_, _ = io.WriteString(stdin, "a\n")
							progressed = true
						} else if idx := bytes.Index(stageBuf, []byte("boot>")); idx >= 0 && bootRetries < 2 {
							stageBuf = stageBuf[idx+len("boot>"):]
							bootRetries++
							time.Sleep(100 * time.Millisecond)
							_, _ = io.WriteString(stdin, "\n")
							progressed = true
						}

					case stageWaitRespLocation:
						const (
							p1 = "Response file location?"
							p2 = "Location of response file"
						)
						if idx := bytes.Index(stageBuf, []byte(p1)); idx >= 0 {
							stageBuf = stageBuf[idx+len(p1):]
							stage = stageWaitFinish
							time.Sleep(50 * time.Millisecond)
							_, _ = io.WriteString(stdin, respURL+"\n")
							progressed = true
						} else if idx := bytes.Index(stageBuf, []byte(p2)); idx >= 0 {
							stageBuf = stageBuf[idx+len(p2):]
							stage = stageWaitFinish
							time.Sleep(50 * time.Millisecond)
							_, _ = io.WriteString(stdin, respURL+"\n")
							progressed = true
						}

					case stageWaitFinish:
						if len(stageBuf) > 4096 {
							stageBuf = stageBuf[len(stageBuf)-4096:]
						}
						mu.Lock()
						if bytes.Contains(stageBuf, []byte("CONGRATULATIONS!")) {
							sawDone = true
						} else if abortReason == "" {
							switch {
							case bytes.Contains(stageBuf, []byte("has no answer in response file")):
								abortReason = "unanswered prompt in OpenBSD response file"
							case bytes.Contains(stageBuf, []byte("Autoinstall failed")):
								abortReason = "OpenBSD autoinstall reported failure"
							case bytes.Contains(stageBuf, []byte("(I)nstall, (U)pgrade, (A)utoinstall or (S)hell?")):
								abortReason = "OpenBSD autoinstall dropped back to installer menu"
							}
							if abortReason != "" && cmd.Process != nil {
								_ = cmd.Process.Kill()
							}
						}
						mu.Unlock()
					}

					if !progressed {
						break
					}
				}
			}
			if rErr != nil {
				doneRead <- rErr
				return
			}
		}
	}()

	// Drain StdoutPipe to EOF before cmd.Wait() closes the parent read descriptor.
	<-doneRead
	waitErr := cmd.Wait()
	mu.Lock()
	completed := sawDone
	reason := abortReason
	mu.Unlock()

	if reason != "" {
		return fmt.Errorf("box: %s (tail=%s)", reason, tailFile(logPath, 1000))
	}
	if waitErr != nil {
		return fmt.Errorf("box: OpenBSD autoinstall QEMU exited with error (tail=%s): %w", tailFile(logPath, 1000), waitErr)
	}
	if !completed {
		return fmt.Errorf("box: OpenBSD autoinstall exited before CONGRATULATIONS banner (tail=%s)", tailFile(logPath, 1000))
	}
	return nil
}

func finalizeOpenBSDBase(ctx context.Context, diskPath, privKeyPath, accel, cpuArg string) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	sshPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	args := []string{
		"-machine", "q35",
		"-accel", accel,
		"-cpu", cpuArg,
		"-m", "768",
		"-smp", "1",
		"-display", "none",
		"-no-reboot",
		"-drive", fmt.Sprintf("file=%s,if=none,id=hd0,format=qcow2,cache=writeback", diskPath),
		"-device", "virtio-blk-pci,drive=hd0,bootindex=1",
		"-netdev", fmt.Sprintf("user,id=net0,hostfwd=tcp:127.0.0.1:%d-:22", sshPort),
		"-device", "virtio-net-pci,netdev=net0",
	}

	cmd := exec.CommandContext(ctx, "qemu-system-x86_64", args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()

	sshBase := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=3",
		"-i", privKeyPath,
		"-p", fmt.Sprintf("%d", sshPort),
		"root@127.0.0.1",
	}

	deadline := time.Now().Add(2 * time.Minute)
	ready := false
	for time.Now().Before(deadline) {
		probe := exec.CommandContext(ctx, "ssh", append(sshBase, "true")...)
		if probe.Run() == nil {
			ready = true
			break
		}
		time.Sleep(time.Second)
	}
	if !ready {
		return errors.New("box: timed out waiting for OpenBSD pass-2 SSH finalization boot")
	}

	setupScript := strings.Join([]string{
		"set -eu",
		"printf 'permit nopass keepenv :wheel\\npermit nopass keepenv vagrant\\n' > /etc/doas.conf",
		"chmod 0600 /etc/doas.conf",
		"doas -C /etc/doas.conf",
		"printf 'https://cdn.openbsd.org/pub/OpenBSD\\n' > /etc/installurl",
		"install -d -m 0700 -o vagrant -g vagrant /home/vagrant/.ssh",
		"cp /root/.ssh/authorized_keys /home/vagrant/.ssh/authorized_keys",
		"chown vagrant:vagrant /home/vagrant/.ssh/authorized_keys",
		"chmod 0600 /home/vagrant/.ssh/authorized_keys",
		"rm -f /etc/ssh/ssh_host_*",
		"sync",
		"nohup sh -c 'sleep 1; halt -p' >/dev/null 2>&1 &",
	}, "\n")

	cfgCmd := exec.CommandContext(ctx, "ssh", append(sshBase, setupScript)...)
	if out, err := cfgCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("box: OpenBSD pass-2 setup failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return cmd.Wait()
}

func tailFile(path string, maxBytes int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err.Error()
	}
	if len(raw) > maxBytes {
		raw = raw[len(raw)-maxBytes:]
	}
	return strings.TrimSpace(string(raw))
}

func detectBakeAccel() (accel, cpu string) {
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
			_ = f.Close()
			return "kvm", "host"
		}
	}
	if runtime.GOOS == "darwin" && runtime.GOARCH == "amd64" {
		return "hvf", "host"
	}
	return "tcg", "max"
}
