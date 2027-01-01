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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aladrin/gorgon/internal/iso9660"
	"github.com/aladrin/gorgon/internal/signify"
)

// Devuan611NetinstallSHA256 is the official SHA-256 digest for devuan_excalibur_6.1.1_amd64_netinstall.iso
// published in https://files.devuan.org/devuan_excalibur/installer-iso/SHA256SUMS.txt.
const Devuan611NetinstallSHA256 = "87be42bfcec010f90f86444b404c1efeefbdc9b08a2e82f766d6defefdf654e4"

const devuanSeedInitScript = `#!/bin/sh
### BEGIN INIT INFO
# Provides:          gorgon-seed
# Required-Start:    $local_fs
# Should-Start:      udev
# Required-Stop:
# X-Start-Before:    ssh rsyslog
# Default-Start:     2 3 4 5
# Default-Stop:
# Short-Description: Apply Gorgon NoCloud cidata seed on sysvinit boot
### END INIT INFO

set -u
PATH="/sbin:/bin:/usr/sbin:/usr/bin"
export PATH

log_err() {
    msg="gorgon-seed: $*"
    printf '%s\n' "$msg" >&2
    if [ -w /dev/console ]; then
        printf '%s\n' "$msg" > /dev/console 2>/dev/null || true
    fi
    if command -v logger >/dev/null 2>&1; then
        logger -t gorgon-seed "$*" 2>/dev/null || true
    fi
}

mount_cidata() {
    mnt="$1"
    for cand in \
        "$(blkid -L cidata 2>/dev/null || true)" \
        "$(blkid -L CIDATA 2>/dev/null || true)" \
        /dev/disk/by-label/cidata \
        /dev/disk/by-label/CIDATA \
        /dev/vd[a-z] \
        /dev/sd[a-z] \
        /dev/sr[0-9]; do
        [ -n "$cand" ] && [ -b "$cand" ] || continue
        if mount -t iso9660 -o ro "$cand" "$mnt" 2>/dev/null; then
            if [ -f "$mnt/meta-data" ] && [ -f "$mnt/user-data" ]; then
                return 0
            fi
            umount "$mnt" 2>/dev/null || true
        fi
    done
    return 1
}

rotate_host_keys() {
    bak="/etc/ssh/.gorgon-hostkeys-bak.$$"
    mkdir -p "$bak"
    for f in /etc/ssh/ssh_host_*; do
        [ -e "$f" ] || continue
        mv "$f" "$bak/" || {
            mv "$bak"/ssh_host_* /etc/ssh/ 2>/dev/null || true
            rmdir "$bak" 2>/dev/null || true
            log_err "failed staging old SSH host keys"
            return 1
        }
    done
    if ssh-keygen -A >/dev/null 2>&1 && [ -s /etc/ssh/ssh_host_ed25519_key ]; then
        rm -rf "$bak"
        if [ -x /etc/init.d/ssh ] && /etc/init.d/ssh status >/dev/null 2>&1; then
            /etc/init.d/ssh reload >/dev/null 2>&1 || /etc/init.d/ssh restart >/dev/null 2>&1 || true
        fi
        return 0
    fi
    rm -f /etc/ssh/ssh_host_* 2>/dev/null || true
    mv "$bak"/ssh_host_* /etc/ssh/ 2>/dev/null || true
    rmdir "$bak" 2>/dev/null || true
    log_err "ssh-keygen -A failed to generate host keys"
    return 1
}

apply_seed() {
    mkdir -p /run/gorgon-cidata /var/lib/gorgon
    inst_id=""

    if mount_cidata /run/gorgon-cidata; then
        inst_id=$(awk -F': *' '$1 == "instance-id" { sub(/\r$/, "", $2); print $2; exit }' /run/gorgon-cidata/meta-data 2>/dev/null)
        hn=$(awk -F': *' '$1 == "local-hostname" { sub(/\r$/, "", $2); print $2; exit }' /run/gorgon-cidata/meta-data 2>/dev/null)
        if [ -n "$hn" ]; then
            printf '%s\n' "$hn" > /etc/hostname.tmp && mv /etc/hostname.tmp /etc/hostname
            hostname "$hn" 2>/dev/null || true
            if [ -f /etc/hosts ]; then
                awk -v h="$hn" '
                    /^127\.0\.1\.1[[:space:]]/ {
                        if (!done) { print "127.0.1.1\t" h; done=1 }
                        next
                    }
                    { print }
                    END { if (!done) print "127.0.1.1\t" h }
                ' /etc/hosts > /etc/hosts.tmp && chmod 0644 /etc/hosts.tmp && mv /etc/hosts.tmp /etc/hosts
            fi
        fi

        if [ -f /run/gorgon-cidata/user-data ]; then
            key_dir="/run/gorgon-keys.$$"
            mkdir -p "$key_dir"
            chmod 0700 "$key_dir"
            awk -v outdir="$key_dir" '
                { sub(/\r$/, "") }
                /^users:[[:space:]]*$/ { in_u=1; cur=""; in_k=0; next }
                in_u && /^[^[:space:]#]/ { in_u=0; cur=""; in_k=0 }
                in_u && /^[[:space:]]*-[[:space:]]*name:[[:space:]]*/ {
                    line=$0
                    sub(/^[[:space:]]*-[[:space:]]*name:[[:space:]]*/, "", line)
                    gsub(/["\047[:space:]]/, "", line)
                    cur=line
                    in_k=0
                    if (cur != "" && cur !~ /\//) {
                        print cur >> (outdir "/_users")
                    }
                    next
                }
                in_u && cur != "" && /^[[:space:]]*ssh_authorized_keys:[[:space:]]*$/ {
                    in_k=1
                    next
                }
                in_u && cur != "" && in_k && /^[[:space:]]*-[[:space:]]+/ {
                    k=$0
                    sub(/^[[:space:]]*-[[:space:]]+/, "", k)
                    if (k != "") {
                        print k >> (outdir "/" cur ".keys")
                    }
                    next
                }
                in_u && in_k && /^[[:space:]]*[a-zA-Z0-9_-]+:/ {
                    in_k=0
                }
            ' /run/gorgon-cidata/user-data 2>/dev/null

            if [ -f "$key_dir/_users" ]; then
                root_listed=0
                for acct in $(awk '!seen[$0]++' "$key_dir/_users"); do
                    [ "$acct" = "root" ] && root_listed=1
                    if ! id "$acct" >/dev/null 2>&1; then
                        useradd -m -s /bin/bash "$acct" >/dev/null 2>&1 || true
                        usermod -p '*' "$acct" >/dev/null 2>&1 || true
                    fi
                    if [ "$acct" != "root" ]; then
                        mkdir -p /etc/sudoers.d
                        printf 'Defaults !requiretty\n%s ALL=(ALL) NOPASSWD: ALL\n' "$acct" > "/etc/sudoers.d/90-gorgon-${acct}.tmp"
                        chmod 0440 "/etc/sudoers.d/90-gorgon-${acct}.tmp"
                        mv "/etc/sudoers.d/90-gorgon-${acct}.tmp" "/etc/sudoers.d/90-gorgon-${acct}"
                    fi
                    hdir=$(awk -F: -v u="$acct" '$1 == u { print $6; exit }' /etc/passwd)
                    if [ -n "$hdir" ] && [ -d "$hdir" ] && [ -f "$key_dir/${acct}.keys" ]; then
                        install -d -m 0700 -o "$acct" -g "$acct" "$hdir/.ssh"
                        awk '!seen[$0]++' "$key_dir/${acct}.keys" > "$hdir/.ssh/authorized_keys.tmp"
                        chown "$acct:$acct" "$hdir/.ssh/authorized_keys.tmp"
                        chmod 0600 "$hdir/.ssh/authorized_keys.tmp"
                        mv "$hdir/.ssh/authorized_keys.tmp" "$hdir/.ssh/authorized_keys"
                    fi
                done
                if [ "$root_listed" -eq 0 ]; then
                    rm -f /root/.ssh/authorized_keys
                fi
            fi
            rm -rf "$key_dir"
        fi
        umount /run/gorgon-cidata 2>/dev/null || true
    fi
    rmdir /run/gorgon-cidata 2>/dev/null || true

    prev_id=""
    if [ -f /var/lib/gorgon/instance-id ]; then
        prev_id=$(cat /var/lib/gorgon/instance-id 2>/dev/null || true)
    fi
    need_keys=0
    if [ ! -s /etc/ssh/ssh_host_ed25519_key ]; then
        need_keys=1
    elif [ -n "$inst_id" ] && [ "$inst_id" != "$prev_id" ]; then
        need_keys=1
    fi
    if [ "$need_keys" -eq 1 ]; then
        if ! rotate_host_keys; then
            return 1
        fi
    fi
    if [ -n "$inst_id" ]; then
        printf '%s\n' "$inst_id" > /var/lib/gorgon/instance-id.tmp && mv /var/lib/gorgon/instance-id.tmp /var/lib/gorgon/instance-id
    fi
    return 0
}

case "${1:-start}" in
    start|restart|reload|force-reload)
        apply_seed
        ;;
    stop|status)
        exit 0
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status}" >&2
        exit 2
        ;;
esac
`

// BuildDevuanPreseed renders a deterministic Debian/Devuan Installer (d-i) preseed configuration
// installing Devuan 6 ("Excalibur") with sysvinit (PID 1 init, zero systemd), the gorgon lab account,
// passwordless sudo, OpenSSH, rsync, ca-certificates, procps, and rsyslog (/dev/log).
func BuildDevuanPreseed(hostname, aptMirrorHost, aptMirrorDir string, httpPort int) string {
	if strings.TrimSpace(hostname) == "" {
		hostname = "devuan"
	}
	if strings.TrimSpace(aptMirrorHost) == "" {
		aptMirrorHost = "deb.devuan.org"
	}
	if strings.TrimSpace(aptMirrorDir) == "" {
		aptMirrorDir = "/merged"
	}

	return fmt.Sprintf(`#_preseed_V1
d-i debian-installer/locale string en_US.UTF-8
d-i localechooser/supported-locales multiselect en_US.UTF-8
d-i console-setup/ask_detect boolean false
d-i keyboard-configuration/xkb-keymap select us

d-i netcfg/choose_interface select auto
d-i netcfg/get_hostname string %s
d-i netcfg/get_domain string gorgon.local
d-i netcfg/hostname string %s
d-i hw-detect/load_firmware boolean false

d-i mirror/country string manual
d-i mirror/protocol string http
d-i mirror/http/hostname string %s
d-i mirror/http/directory string %s
d-i mirror/http/proxy string
d-i mirror/suite string stable
d-i mirror/codename string excalibur

d-i apt-setup/use_mirror boolean true
d-i apt-setup/cdrom/set-first boolean false
d-i apt-setup/cdrom/set-next boolean false
d-i apt-setup/cdrom/set-failed boolean false
d-i apt-setup/non-free-firmware boolean false
d-i apt-setup/non-free boolean false
d-i apt-setup/contrib boolean false
d-i apt-setup/enable-source-repositories boolean false
d-i apt-setup/services-select multiselect security, updates

d-i passwd/root-login boolean false
d-i passwd/make-user boolean true
d-i passwd/user-fullname string Gorgon Lab User
d-i passwd/username string gorgon
d-i passwd/user-password password gorgon-bake-ephemeral
d-i passwd/user-password-again password gorgon-bake-ephemeral
d-i user-setup/allow-password-weak boolean true
d-i user-setup/encrypt-home boolean false

d-i clock-setup/utc boolean true
d-i time/zone string UTC
d-i clock-setup/ntp boolean false

d-i partman-auto/disk string /dev/vda
d-i partman-auto/method string regular
d-i partman-lvm/device_remove_lvm boolean true
d-i partman-md/device_remove_md boolean true
d-i partman-auto/expert_recipe string \
  gorgon-root :: \
    4096 10000 -1 ext4 \
      $primary{ } $bootable{ } \
      method{ format } format{ } \
      use_filesystem{ } filesystem{ ext4 } \
      mountpoint{ / } \
    .
d-i partman-auto/choose_recipe select gorgon-root
d-i partman-basicfilesystems/no_swap boolean false
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true

d-i choose-init/select_init select sysvinit

tasksel tasksel/first multiselect standard
d-i pkgsel/run_tasksel boolean false
d-i pkgsel/include string openssh-server sudo rsync ca-certificates rsyslog bsdextrautils procps iproute2 ifupdown curl
d-i pkgsel/upgrade select none
d-i pkgsel/update-policy select none
d-i pkgsel/updatedb boolean false
popularity-contest popularity-contest/participate boolean false

d-i grub-installer/only_debian boolean true
d-i grub-installer/with_other_os boolean false
d-i grub-installer/bootdev string /dev/vda
d-i debian-installer/add-kernel-opts string console=ttyS0,115200n8 net.ifnames=0 biosdevname=0

d-i preseed/late_command string wget -q -O /tmp/gorgon-late.sh http://10.0.2.2:%d/late.sh && sh -eux /tmp/gorgon-late.sh

d-i finish-install/reboot_in_progress note
d-i debian-installer/exit/poweroff boolean true
`, hostname, hostname, aptMirrorHost, aptMirrorDir, httpPort)
}

func buildDevuanLateScript(httpPort int) string {
	return fmt.Sprintf(`#!/bin/sh
set -eux

sed -i '/^deb cdrom:/d' /target/etc/apt/sources.list

mkdir -p \
  /target/etc/sudoers.d \
  /target/etc/ssh/sshd_config.d \
  /target/etc/network/interfaces.d \
  /target/var/lib/gorgon \
  /target/home/gorgon/.ssh \
  /target/root/.ssh

cat > /target/etc/sudoers.d/90-gorgon << 'EOF_SUDO'
Defaults !requiretty
gorgon ALL=(ALL) NOPASSWD: ALL
EOF_SUDO
chmod 0440 /target/etc/sudoers.d/90-gorgon
in-target visudo -cf /etc/sudoers.d/90-gorgon

in-target usermod -p '*' gorgon
in-target usermod -p '*' root

wget -q -O /target/home/gorgon/.ssh/authorized_keys http://10.0.2.2:%d/authorized_keys
cp /target/home/gorgon/.ssh/authorized_keys /target/root/.ssh/authorized_keys
chmod 0700 /target/home/gorgon/.ssh /target/root/.ssh
chmod 0600 /target/home/gorgon/.ssh/authorized_keys /target/root/.ssh/authorized_keys
in-target chown -R gorgon:gorgon /home/gorgon/.ssh

cat > /target/etc/ssh/sshd_config.d/90-gorgon.conf << 'EOF_SSHD'
PermitRootLogin prohibit-password
PasswordAuthentication no
UseDNS no
EOF_SSHD
chmod 0644 /target/etc/ssh/sshd_config.d/90-gorgon.conf

cat > /target/etc/network/interfaces << 'EOF_IF'
source /etc/network/interfaces.d/*

auto lo
iface lo inet loopback

allow-hotplug eth0
auto eth0
iface eth0 inet dhcp
EOF_IF
chmod 0644 /target/etc/network/interfaces

wget -q -O /target/etc/init.d/gorgon-seed http://10.0.2.2:%d/gorgon-seed.init
chmod 0755 /target/etc/init.d/gorgon-seed
in-target update-rc.d gorgon-seed defaults

wget -q -O /dev/null http://10.0.2.2:%d/done
if [ -w /dev/ttyS0 ]; then
  printf '\nGORGON_DEVUAN_PRESEED_LATE_OK\n' > /dev/ttyS0 || true
fi
`, httpPort, httpPort, httpPort)
}

func (m *Manager) bakeDevuan(ctx context.Context, entry CatalogEntry) (*Metadata, error) {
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
	isoName := path.Base(u.Path)
	isoPath := filepath.Join(dlDir, isoName)

	verifiedBy, isoSHA256, err := m.ensureDevuanInstallISO(ctx, entry, isoPath, isoName)
	if err != nil {
		return nil, err
	}

	boxDir := filepath.Join(m.BoxesDir, BoxSlug(entry.Name, entry.Arch))
	if err := os.MkdirAll(boxDir, 0o755); err != nil {
		return nil, err
	}

	kernelPath := filepath.Join(boxDir, fmt.Sprintf("vmlinuz-%d", os.Getpid()))
	initrdPath := filepath.Join(boxDir, fmt.Sprintf("preamble-%d.gz", os.Getpid()))
	workDisk := filepath.Join(boxDir, fmt.Sprintf("bake-%d.qcow2", os.Getpid()))
	compactTmp := filepath.Join(boxDir, fmt.Sprintf("compact-%d.qcow2", os.Getpid()))
	defer func() {
		_ = os.Remove(kernelPath)
		_ = os.Remove(initrdPath)
		_ = os.Remove(workDisk)
		_ = os.Remove(compactTmp)
	}()

	m.Logf("==> box: Streaming Devuan installer kernel & stage-1 initrd from verified %s...", isoName)
	if _, err := iso9660.ExtractPathToFile(isoPath, "boot/isolinux/linux", kernelPath); err != nil {
		return nil, fmt.Errorf("box: extract Devuan kernel from ISO: %w", err)
	}
	if _, err := iso9660.ExtractPathToFile(isoPath, "boot/isolinux/preamble.gz", initrdPath); err != nil {
		return nil, fmt.Errorf("box: extract Devuan preamble.gz from ISO: %w", err)
	}

	qemuImg := os.Getenv("GORGON_QEMU_IMG")
	if qemuImg == "" {
		qemuImg = "qemu-img"
	}
	if out, err := exec.CommandContext(ctx, qemuImg, "create", "-f", "qcow2", workDisk, "16G").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("box: qemu-img create Devuan bake target: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	aptHost := strings.TrimSpace(os.Getenv("GORGON_DEVUAN_APT_HOST"))
	if aptHost == "" {
		aptHost = "deb.devuan.org"
	}
	aptDir := strings.TrimSpace(os.Getenv("GORGON_DEVUAN_APT_DIR"))
	if aptDir == "" {
		aptDir = "/merged"
	}

	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	preseedBody := BuildDevuanPreseed("devuan", aptHost, aptDir, httpPort)
	lateBody := buildDevuanLateScript(httpPort)
	var httpDone atomic.Bool

	mux := http.NewServeMux()
	mux.HandleFunc("/preseed.cfg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, preseedBody)
	})
	mux.HandleFunc("/late.sh", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, lateBody)
	})
	mux.HandleFunc("/gorgon-seed.init", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, devuanSeedInitScript)
	})
	mux.HandleFunc("/authorized_keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, strings.TrimSpace(pubKey)+"\n")
	})
	mux.HandleFunc("/done", func(w http.ResponseWriter, r *http.Request) {
		httpDone.Store(true)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "OK\n")
	})
	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(httpLn) }()
	defer func() { _ = httpSrv.Close() }()

	accel, cpuArg := detectBakeAccel()
	preseedURL := fmt.Sprintf("http://10.0.2.2:%d/preseed.cfg", httpPort)
	// Place `nomodeset` first so stage-1 preamble.gz `cmdenv` skips shell eval while passing all KEY=VALUE
	// parameters cleanly through `switch_root /target /usr/bin/env` into debian-installer.
	kernelCmdline := strings.Join([]string{
		"nomodeset",
		"auto=true",
		"priority=critical",
		"DEBIAN_FRONTEND=text",
		"locale=en_US.UTF-8",
		"keymap=us",
		"interface=auto",
		"hostname=devuan",
		"domain=gorgon.local",
		"url=" + preseedURL,
		"console=ttyS0,115200n8",
		"---",
		"console=ttyS0,115200n8",
		"net.ifnames=0",
		"biosdevname=0",
	}, " ")

	m.Logf("==> box: Running unattended Devuan 6 (Excalibur, sysvinit) installation (%s)...", accel)
	args := []string{
		"-machine", "q35",
		"-accel", accel,
		"-cpu", cpuArg,
		"-m", "1536",
		"-smp", "2",
		"-display", "none",
		"-monitor", "none",
		"-no-reboot",
		"-device", "virtio-rng-pci",
		"-kernel", kernelPath,
		"-initrd", initrdPath,
		"-append", kernelCmdline,
		"-drive", fmt.Sprintf("file=%s,if=none,id=hd0,format=qcow2,cache=writeback,discard=unmap", workDisk),
		"-device", "virtio-blk-pci,drive=hd0,bootindex=2",
		"-cdrom", isoPath,
		"-netdev", "user,id=net0,domainname=gorgon.local",
		"-device", "virtio-net-pci,netdev=net0",
		"-serial", "stdio",
	}

	qemuBin := os.Getenv("GORGON_QEMU_BIN")
	if qemuBin == "" {
		qemuBin = "qemu-system-x86_64"
	}

	logPath := filepath.Join(boxDir, "autoinstall.log")
	bakeCtx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	err = runDevuanSerialAutoinstall(bakeCtx, qemuBin, args, logPath, &httpDone)
	cancel()
	if err != nil {
		return nil, err
	}

	m.Logf("==> box: Verifying Devuan 6 sysvinit boot & sanitizing golden base image...")
	pass2Ctx, pass2Cancel := context.WithTimeout(ctx, 4*time.Minute)
	err = finalizeDevuanBase(pass2Ctx, qemuBin, workDisk, privKeyPath, accel, cpuArg)
	pass2Cancel()
	if err != nil {
		return nil, err
	}

	m.Logf("==> box: Compacting Devuan 6 qcow2 base image...")
	if out, err := exec.CommandContext(ctx, qemuImg, "convert", "-O", "qcow2", workDisk, compactTmp).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("box: qemu-img convert compact Devuan base: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	_ = os.Remove(workDisk)

	dstDisk := filepath.Join(boxDir, "box.qcow2")
	if err := os.Rename(compactTmp, dstDisk); err != nil {
		return nil, err
	}
	diskSum, err := signify.FileSHA256(dstDisk)
	if err != nil {
		return nil, err
	}

	meta := &Metadata{
		Name:       entry.Name,
		Arch:       entry.Arch,
		OSFamily:   entry.OSFamily,
		InitSystem: "sysvinit",
		Firmware:   "bios",
		DiskPath:   dstDisk,
		SHA256:     diskSum,
		SourceURL:  fmt.Sprintf("%s (iso sha256=%s)", entry.URL, isoSHA256),
		VerifiedBy: verifiedBy,
		CreatedAt:  time.Now().UTC(),
	}
	if err := writeMetadata(filepath.Join(boxDir, "metadata.json"), meta); err != nil {
		return nil, err
	}
	m.Logf("==> box: Devuan 6 (Excalibur, sysvinit) golden image ready (%s, %s)", dstDisk, verifiedBy)
	return meta, nil
}

func (m *Manager) ensureDevuanInstallISO(ctx context.Context, entry CatalogEntry, isoPath, isoName string) (verifiedBy, digest string, err error) {
	wantPinned := strings.ToLower(strings.TrimSpace(entry.SHA256))
	wantManifest := ""
	if entry.ChecksumURL != "" {
		rawManifest, err := m.fetchSmallBytes(ctx, entry.ChecksumURL)
		if err != nil {
			if wantPinned == "" {
				return "", "", fmt.Errorf("box: fetch Devuan checksum manifest %s: %w", entry.ChecksumURL, err)
			}
			m.Logf("==> box: Warning: upstream checksum manifest unreachable (%v); enforcing pinned SHA-256", err)
		} else {
			algo, hexSum, lErr := LookupChecksum(rawManifest, isoName)
			if lErr != nil {
				return "", "", fmt.Errorf("box: %w", lErr)
			}
			if algo != "sha256" {
				return "", "", fmt.Errorf("box: unexpected Devuan checksum algorithm %q", algo)
			}
			wantManifest = strings.ToLower(hexSum)
			if wantPinned != "" && subtle.ConstantTimeCompare([]byte(wantPinned), []byte(wantManifest)) != 1 {
				return "", "", fmt.Errorf("%w: %s upstream manifest (%s) disagrees with pinned sha256 (%s)",
					ErrChecksumMismatch, isoName, wantManifest, wantPinned)
			}
		}
	}

	if wantPinned == "" && wantManifest == "" {
		return "", "", fmt.Errorf("box: refusing unverified Devuan installer media %q (sha256 or checksum_url required)", isoName)
	}

	verifyISO := func(p string) (string, string, error) {
		got, err := signify.FileSHA256(p)
		if err != nil {
			return "", "", err
		}
		if wantPinned != "" && subtle.ConstantTimeCompare([]byte(got), []byte(wantPinned)) != 1 {
			return "", "", fmt.Errorf("%w: %s got %s, want pinned %s", ErrChecksumMismatch, isoName, got, wantPinned)
		}
		if wantManifest != "" && subtle.ConstantTimeCompare([]byte(got), []byte(wantManifest)) != 1 {
			return "", "", fmt.Errorf("%w: %s got %s, want upstream %s", ErrChecksumMismatch, isoName, got, wantManifest)
		}
		switch {
		case wantPinned != "" && wantManifest != "":
			return "pinned+upstream-sha256", got, nil
		case wantPinned != "":
			return "pinned-sha256", got, nil
		default:
			return "upstream-sha256", got, nil
		}
	}

	if _, statErr := os.Stat(isoPath); statErr == nil {
		if vb, dg, vErr := verifyISO(isoPath); vErr == nil {
			m.Logf("==> box: Reusing verified %s (%s)", isoName, vb)
			return vb, dg, nil
		}
	}

	tmpPath := fmt.Sprintf("%s.part-%d", isoPath, os.Getpid())
	defer func() { _ = os.Remove(tmpPath) }()

	m.Logf("==> box: Downloading Devuan installer %s...", entry.URL)
	if _, _, err := m.downloadAndHash(ctx, entry.URL, tmpPath); err != nil {
		return "", "", err
	}
	vb, dg, err := verifyISO(tmpPath)
	if err != nil {
		return "", "", err
	}
	if err := os.Rename(tmpPath, isoPath); err != nil {
		return "", "", err
	}
	return vb, dg, nil
}

func runDevuanSerialAutoinstall(ctx context.Context, qemuBin string, args []string, logPath string, httpDone *atomic.Bool) error {
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer logFile.Close()

	cmd := exec.CommandContext(ctx, qemuBin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = logFile

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("box: start %s for Devuan autoinstall: %w", qemuBin, err)
	}

	var (
		mu          sync.Mutex
		sawLateOK   bool
		abortReason string
	)

	doneRead := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		var window []byte
		for {
			n, rErr := stdout.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				_, _ = logFile.Write(chunk)
				window = append(window, chunk...)
				if len(window) > 8192 {
					window = window[len(window)-8192:]
				}
				mu.Lock()
				if bytes.Contains(window, []byte("GORGON_DEVUAN_PRESEED_LATE_OK")) {
					sawLateOK = true
				}
				if abortReason == "" {
					switch {
					case bytes.Contains(window, []byte("=== EMERG command shell ===")) ||
						bytes.Contains(window, []byte("Starting emergency shell")):
						abortReason = "Devuan stage-1 preamble dropped to emergency shell"
					case bytes.Contains(window, []byte("Kernel panic - not syncing")):
						abortReason = "Devuan installer kernel panic"
					case bytes.Contains(window, []byte("Installation step failed")):
						abortReason = "Devuan debian-installer reported a failed installation step"
					case bytes.Contains(window, []byte("Failed to retrieve the preconfiguration file")) ||
						bytes.Contains(window, []byte("Failed to load preconfiguration file")):
						abortReason = "Devuan installer failed to load preseed.cfg"
					case bytes.Contains(window, []byte("Execution of preseeded command")) &&
						bytes.Contains(window, []byte("failed with exit code")):
						abortReason = "Devuan preseed late_command failed"
					}
					if abortReason != "" && cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
				}
				mu.Unlock()
			}
			if rErr != nil {
				doneRead <- rErr
				return
			}
		}
	}()

	<-doneRead
	waitErr := cmd.Wait()

	mu.Lock()
	completed := sawLateOK || (httpDone != nil && httpDone.Load())
	reason := abortReason
	mu.Unlock()

	if reason != "" {
		return fmt.Errorf("box: %s (tail=%s)", reason, tailFile(logPath, 1600))
	}
	if waitErr != nil {
		return fmt.Errorf("box: Devuan autoinstall QEMU exited with error (tail=%s): %w", tailFile(logPath, 1600), waitErr)
	}
	if !completed {
		return fmt.Errorf("box: Devuan autoinstall exited before completion marker (tail=%s)", tailFile(logPath, 1600))
	}
	return nil
}

func finalizeDevuanBase(ctx context.Context, qemuBin, diskPath, privKeyPath, accel, cpuArg string) error {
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
		"-m", "1024",
		"-smp", "2",
		"-display", "none",
		"-no-reboot",
		"-device", "virtio-rng-pci",
		"-drive", fmt.Sprintf("file=%s,if=none,id=hd0,format=qcow2,cache=writeback,discard=unmap", diskPath),
		"-device", "virtio-blk-pci,drive=hd0,bootindex=1",
		"-netdev", fmt.Sprintf("user,id=net0,hostfwd=tcp:127.0.0.1:%d-:22", sshPort),
		"-device", "virtio-net-pci,netdev=net0",
	}

	cmd := exec.CommandContext(ctx, qemuBin, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}()

	sshBin := os.Getenv("GORGON_SSH_BIN")
	if sshBin == "" {
		sshBin = "ssh"
	}
	sshBase := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=3",
		"-i", privKeyPath,
		"-p", fmt.Sprintf("%d", sshPort),
		"gorgon@127.0.0.1",
	}

	deadline := time.Now().Add(2 * time.Minute)
	ready := false
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		probe := exec.CommandContext(ctx, sshBin, append(sshBase, "true")...)
		if probe.Run() == nil {
			ready = true
			break
		}
		time.Sleep(time.Second)
	}
	if !ready {
		return errors.New("box: timed out waiting for Devuan pass-2 SSH verification boot")
	}

	finalScript := `set -eu
PATH="/sbin:/bin:/usr/sbin:/usr/bin"
export PATH

pid1=$(ps -p 1 -o comm= | tr -d '[:space:]')
if [ "$pid1" = "systemd" ] || [ -d /run/systemd/system ]; then
    echo "FATAL: unexpected systemd runtime in Devuan bake (pid1=$pid1)" >&2
    exit 1
fi
for req in rsync sudo sshd logger ip ifup; do
    if ! command -v "$req" >/dev/null 2>&1; then
        echo "FATAL: missing required command $req in Devuan base image" >&2
        exit 1
    fi
done
if [ ! -S /dev/log ]; then
    echo "FATAL: expected /dev/log UNIX syslog socket from rsyslog" >&2
    exit 1
fi
if [ ! -x /etc/init.d/gorgon-seed ]; then
    echo "FATAL: missing /etc/init.d/gorgon-seed" >&2
    exit 1
fi
if [ -f /etc/inittab ] && ! grep -Eq '^[^#].*ttyS0' /etc/inittab; then
    printf 'GS0:2345:respawn:/sbin/getty -L ttyS0 115200 vt100\n' >> /etc/inittab
fi

apt-get clean || true
rm -rf /var/lib/apt/lists/* /var/lib/dhcp/* /var/lib/gorgon/instance-id
rm -f /etc/udev/rules.d/70-persistent-net.rules /etc/ssh/ssh_host_*
fstrim / >/dev/null 2>&1 || true
sync
nohup sh -c 'sleep 1; /sbin/poweroff' >/dev/null 2>&1 &
`

	cfgCmd := exec.CommandContext(ctx, sshBin, append(sshBase, "sudo -n sh -s")...)
	cfgCmd.Stdin = strings.NewReader(finalScript)
	if out, err := cfgCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("box: Devuan pass-2 verification/cleanup failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return cmd.Wait()
}
