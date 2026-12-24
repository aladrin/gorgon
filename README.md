<p align="center"><img src="gorgon.png" alt="Gorgon" width="680"></p>

<h1 align="center">Gorgon</h1>

<p align="center">
  <strong>Zero-CGO, rootless QEMU/KVM & HVF VM orchestrator with a Vagrant-compatible workflow and userland L2 switch</strong>
</p>

**Gorgon** is a single static Go binary (`CGO_ENABLED=0`) that boots, networks, snapshots, and provisions multi-OS virtual machine topologies directly on QEMU (`kvm`, `hvf`, or cross-architecture `tcg`) using a clean declarative `gorgon.yaml` manifest and concise lifecycle commands (`init`, `up`, `ssh`, `provision`, `reload`, `halt`, `destroy`, `snapshot`, `box`).

Unlike traditional VM managers, Gorgon runs **100% unprivileged as a regular user**—no `root` daemons, no `libvirtd`, no VirtualBox kernel modules, and no host `CAP_NET_ADMIN` TAP/bridge setup required. Native boxes provision a dedicated `gorgon` SSH account (with passwordless `sudo`/`doas`/`wheel` escalation) and mount project `synced_folders` at `/gorgon` by default. Multi-VM Ethernet fabrics run over an embedded userland L2 switch (`_switchd`) with MAC learning, `9000`-byte jumbo frames, `.pcap` wire capture, protocol telemetry, and deterministic L2 fault injection (`gorgon chaos`).

### Key Capabilities

* **Pure-Go Static Binary (`CGO_ENABLED=0`):** Verified zero-CGO build and `go vet` across `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, and `openbsd/amd64`.

* **Rootless Hypervisor Execution:** Launches `qemu-system-x86_64` and `qemu-system-aarch64` directly under your user account with per-VM QMP UNIX control sockets, thin Copy-on-Write (`qcow2`) disk overlays, and automatic loopback SSH port allocation.

* **Native & Cross-Architecture Acceleration:** Uses Linux `kvm` (`-cpu host`) and macOS Apple Silicon / Intel `hvf` automatically, with transparent `tcg` (`cortex-a72` + UEFI `pflash`) fallback for running `arm64` guests on `amd64` hosts (and vice versa).

* **Built-in Userland L2 Ethernet Switch (`_switchd`):** Connects VMs over isolated L2 domains supporting `9000`-byte jumbo frames, live `.pcap` packet capture (`gorgon pcap`), protocol frame counters (SSH `:22`, mesh `:9944`, RoCEv2 `:4791`), and rootless chaos engineering (`gorgon chaos` for one-way latency, jitter, packet loss %, TCP/UDP port blackholing, multicast drops, and simulated link-down).

* **Embedded Pure-Go ISO9660 & Signify Cryptography:**

  * Generates deterministic ECMA-119 + Rock Ridge (`RRIP_1991A`) NoCloud `cidata.iso` seed images in memory—supporting both Linux `cloud-init` (Netplan v2) and FreeBSD `BASIC-CLOUDINIT` (`/usr/libexec/nuageinit`).

  * Verifies OpenBSD releases against embedded Ed25519 `signify(1)` public keys and performs unattended serial-console autoinstallation from official `install80.img` media into a reusable golden `qcow2` box with the `gorgon` user and `/etc/doas.conf` pre-configured.

* **Broad Multi-OS & Multi-Bus Guest Support:**

  * **Linux:** Rocky Linux 9, AlmaLinux 9, CentOS Stream 9, Debian 12/13 (`amd64` & `arm64`), Ubuntu 24.04 (`amd64` & `arm64`), openSUSE Leap 15.6, Arch Linux, and Alpine Linux (iproute2 & BusyBox `ip`).

  * **BSD:** OpenBSD 8.0, FreeBSD 14.5 & 15.2 (ZFS `nuageinit` and `lsi` boxes), DragonFly BSD 6, and NetBSD 9.

  * **Illumos / Solaris:** OpenIndiana Hipster (`i440fx` `pc` machine default, `dladm -m` MAC discovery, and `ipadm` static/DHCP L2 plumbing).

  * **Plan 9:** 9front (`i440fx` `pc` machine default, interactive UNIX domain `serial.sock` console, `ssh.wait: false`).

* **Vagrant `.box` & VirtualBox OVF/VMDK Importer:** Pulls boxes directly from the HCP Vagrant Registry (`gorgon box add --vagrant <org>/<box>`) or local `.box`/`.vmdk`/`.vdi`/`.qcow2` files, parses `Vagrantfile` and VirtualBox `box.ovf` XML hardware descriptors, converts disks to `qcow2`, and maps storage/NIC buses (`virtio`, `lsi` `lsi53c895a`, `scsi` `virtio-scsi-pci`, `sata` `ich9-ahci`, `nvme`; `virtio-net-pci`, `e1000`).

* **Fast Snapshots & Serial Console:** Sub-second live QMP `savevm`/`loadvm` snapshots on SeaBIOS guests, offline `qemu-img snapshot` + `efivars.fd` preservation on UEFI guests, `snapshot push`/`pop` stacks, live raw-TTY serial console (`gorgon console`, detach with `Ctrl+]`), and ANSI/CSI terminal-wipe sanitized serial logs (`gorgon console --log`).

* **Zero-Dependency Provisioning & Synced Folders:** Seeds `$GORGON_HOME/keys/id_ed25519` into the `gorgon` guest account on native boxes (and automatically rotates upstream bootstrap keys on imported Vagrant `.box` images), streams multi-file uploads over pure-Go POSIX tar-over-SSH pipes, synchronizes `rsync` or rootless VirtFS `9p` shared folders (defaulting to `/gorgon`), and escalates privileged shell provisioners automatically via `sudo`, `doas`, base FreeBSD PAM `wheel` (`su -m root`), or illumos `pfexec`.

## Host Requirements & Installation

### Required Host Tools

Gorgon orchestrates standard userland tools without elevated privileges:

| Component | Binaries / Paths | Notes | 
| ----- | ----- | ----- | 
| **QEMU System** | `qemu-system-x86_64`, `qemu-system-aarch64`, `qemu-img` | `kvm` group membership on Linux (`/dev/kvm`); `hvf` on macOS | 
| **UEFI Firmware** | `OVMF_CODE.fd` (`amd64`), `AAVMF_CODE.fd` / `edk2-aarch64-code.fd` (`arm64`) | Required for `arm64` and `firmware: uefi` guests (`ovmf` & `qemu-efi-aarch64` on Debian/Ubuntu) | 
| **OpenSSH & Sync** | `ssh`, `ssh-keygen`, `rsync` | Key generation, guest provisioning, and `type: rsync` folders | 
| **Decompression** | `xz` (optional `zstd`) | Used when unpacking `.qcow2.xz` vendor images (e.g. FreeBSD ZFS cloud images) | 

On Debian/Ubuntu hosts:

```
sudo apt-get install qemu-system-x86 qemu-system-arm qemu-utils ovmf qemu-efi-aarch64 openssh-client rsync xz-utils
sudo usermod -aG kvm "$USER"

```

### Build & Install from Source

Requires Go `1.22+`:

```
git clone https://github.com/aladrin/gorgon.git
cd gorgon
make build
sudo make install   # installs static binary to /usr/local/bin/gorgon

```

Verify hypervisor acceleration, binaries, and UEFI firmware discovery:

```
gorgon doctor

```

## Quick Start

```
mkdir demo-lab && cd demo-lab

# 1. Generate a starter gorgon.yaml (defaults to rockylinux/9)
gorgon init rockylinux/9

# 2. Download/verify the golden image, clone a thin CoW overlay, boot, and provision
gorgon up

# 3. Open an interactive SSH shell as user 'gorgon' (or pass -c "<command>")
gorgon ssh -c "uname -a && id"

# 4. Inspect VM state, SSH ports, QMP block I/O, and L2 switch counters
gorgon status
gorgon stats

# 5. Tear down VMs and ephemeral overlays (cached boxes remain in ~/.gorgon.d/boxes)
gorgon destroy -f

```

## Multi-OS `gorgon.yaml` Example

Gorgon can run Linux (`amd64` and cross-arch `arm64` UEFI), OpenBSD, FreeBSD ZFS, OpenIndiana (illumos), and 9front (Plan 9) side-by-side on an isolated jumbo-frame L2 switch:

```
version: 1
name: polyglot-unix-lab

limits:
  max_memory_mb: 10240
  max_cpus: 10

synced_folders:
  - disabled: true

networks:
  mesh-lan:
    subnet: 10.241.10.0/24
    mtu: 9000

machines:
  rocky9:
    primary: true
    hostname: rocky9-node
    box: rockylinux/9
    cpus: 2
    memory: 1536
    io_mode: direct
    disks:
      - name: scratch
        size_gb: 8
        bus: nvme
    nics:
      - network: mesh-lan
        ip: 10.241.10.11/24
    provision:
      - name: upload-config
        type: file
        source: ./configs/node.conf
        destination: /etc/node.conf
        privileged: true
      - name: bootstrap
        type: shell
        privileged: true
        inline: "uname -a && lsblk"

  obsd80:
    hostname: obsd80-rtr
    box: openbsd/8.0
    cpus: 1
    memory: 1024
    nics:
      - network: mesh-lan
        ip: 10.241.10.12/24
    provision:
      - type: shell
        privileged: true
        inline: "ifconfig vio1"

  fbsd145:
    hostname: fbsd145-zfs
    box: freebsd/14.5-zfs
    cpus: 2
    memory: 1536
    nics:
      - network: mesh-lan
        ip: 10.241.10.13/24
    provision:
      - type: shell
        privileged: true
        inline: "zpool status && ifconfig vtnet1"

  arm64-deb12:
    hostname: deb12-arm64
    box: debian/bookworm-arm64
    arch: arm64
    cpus: 2
    memory: 1024
    nics:
      - network: mesh-lan
        ip: 10.241.10.14/24

  illumos:
    hostname: oi-hipster
    box: openindiana/hipster
    cpus: 2
    memory: 3072
    nics:
      - network: mesh-lan
        ip: 10.241.10.15/24
    provision:
      - type: shell
        privileged: true
        inline: "uname -a && /usr/sbin/ipadm show-addr"

  plan9:
    hostname: ninefront
    box: 9front/amd64
    cpus: 1
    memory: 768
    serial_mode: socket
    ssh:
      wait: false

```

## Built-in Box Catalog & Vagrant Importer

List all built-in vendor-direct catalog recipes with `gorgon box catalog`:

| Box Name | Arch | OS Family | Firmware | Upstream Verification | 
| ----- | ----- | ----- | ----- | ----- | 
| `rockylinux/9` | `amd64`, `arm64` | `el` | `bios` / `uefi` | Upstream `CHECKSUM` (SHA-256) | 
| `almalinux/9` | `amd64`, `arm64` | `el` | `bios` / `uefi` | Upstream `CHECKSUM` (SHA-256) | 
| `centos/stream9` | `amd64`, `arm64` | `el` | `bios` / `uefi` | Upstream `SHA256SUM` | 
| `debian/bookworm64` | `amd64` | `debian` | `bios` | Upstream `SHA512SUMS` | 
| `debian/bookworm-arm64` | `arm64` | `debian` | `uefi` | Upstream `SHA512SUMS` | 
| `debian/trixie64` | `amd64` | `debian` | `bios` | Upstream `SHA512SUMS` | 
| `debian/trixie-arm64` | `arm64` | `debian` | `uefi` | Upstream `SHA512SUMS` | 
| `ubuntu/noble64` | `amd64` | `debian` | `bios` | Upstream `SHA256SUMS` | 
| `ubuntu/noble-arm64` | `arm64` | `debian` | `uefi` | Upstream `SHA256SUMS` | 
| `opensuse/leap-15.6` | `amd64`, `arm64` | `suse` | `bios` / `uefi` | Upstream `.sha256` sidecar | 
| `archlinux/cloud` | `amd64` | `arch` | `bios` | Upstream `.SHA256` sidecar | 
| `freebsd/14.5-zfs` | `amd64` | `freebsd` | `bios` | Upstream `CHECKSUM.SHA256` (`.qcow2.xz`) | 
| `freebsd/15.2-zfs` | `amd64` | `freebsd` | `bios` | Upstream `CHECKSUM.SHA256` (`.qcow2.xz`) | 
| `openbsd/8.0` | `amd64` | `openbsd` | `bios` | Embedded Ed25519 `signify` (`SHA256.sig`) + serial autoinstall | 

Shorthand box aliases (`bento/rockylinux-9`, `generic/debian12`, `ubuntu/24.04`, `freebsd/14`, `openbsd/8`, etc.) automatically resolve to their canonical vendor-direct entries.

### Importing HCP Vagrant Registry & Local `.box` / VMDK Archives

Gorgon natively unpacks `libvirt`, `qemu`, and `virtualbox` Vagrant boxes—converting VMDK/VDI/raw images to `qcow2` and preserving guest storage controller (`lsi`, `sata`, `scsi`, `virtio`) and NIC (`e1000`, `virtio-net-pci`) requirements:

```
# Pull and convert a libvirt or VirtualBox OVF/VMDK box from HCP Vagrant Registry
gorgon box add --vagrant generic/freebsd14
gorgon box add --vagrant generic/dragonflybsd6
gorgon box add --vagrant generic/netbsd9
gorgon box add --vagrant generic/alpine319 --provider virtualbox vbox/alpine319

# Import a local .qcow2, .img, .vmdk, .vdi, or .box file with optional hardware overrides
gorgon box add --file ./openindiana-hipster.box --os-family illumos openindiana/hipster
gorgon box add --file ./9front.amd64.qcow2 --os-family plan9 9front/amd64

```

## CLI Reference

| Command | Description | 
| ----- | ----- | 
| `gorgon init [box] [-f] [-m]` | Create a starter `gorgon.yaml` in the current directory | 
| `gorgon validate` | Validate `gorgon.yaml` schema, resource limits, and referenced file paths | 
| `gorgon doctor [--json]` | Inspect QEMU binaries, `kvm`/`hvf` readiness, UEFI firmware, and host tools | 
| `gorgon up [vm...] [--no-provision]` | Boot and provision declared machines (spawning `_switchd` for L2 networks) | 
| `gorgon provision [vm...] [--provision-with name]` | Execute `file` and `shell` provisioners on running machines | 
| `gorgon ssh [vm] [-c cmd] [-- extra]` | Connect to a running machine via OpenSSH | 
| `gorgon ssh-config [vm...] [--host alias]` | Emit OpenSSH `Host` configuration blocks usable with `ssh -F` / `scp -F` | 
| `gorgon console [vm] [--log] [--raw]` | Attach to a live guest `serial.sock` (`Ctrl+]` to detach) or dump sanitized `serial.log` | 
| `gorgon status [vm...] [--json]` | Show status, SSH port, and primary L2 IP of workspace machines | 
| `gorgon global-status [--prune] [--json]` | List all active Gorgon machines across workspaces for the current user | 
| `gorgon port [vm] [--guest port]` | Display `guest => host` forwarded port mappings | 
| `gorgon rsync [vm...]` | Synchronize `type: rsync` shared folders to running guests | 
| `gorgon halt [vm...] [-f]` | Gracefully shut down VMs via QMP `system_powerdown` (or force stop with `-f`) | 
| `gorgon reload [vm...] [--provision]` | Restart machines and apply updated `gorgon.yaml` hardware/network settings | 
| `gorgon destroy [vm...] [-f]` | Terminate VMs, delete CoW overlays/sockets, and stop idle `_switchd` | 
| `gorgon snapshot <save|restore|list|delete|push|pop>` | Manage live QMP snapshots (BIOS) and `qemu-img` + UEFI NVRAM snapshots | 
| `gorgon box <list|catalog|add|remove>` | Inspect, pull, convert, or remove cached golden base images | 
| `gorgon stats [vm...] [--json] [--reset]` | Query QMP `query-blockstats` and L2 switch byte/frame/drop telemetry | 
| `gorgon chaos <set|clear|status>` | Inject or clear L2 switch latency, jitter, packet loss, or TCP/UDP port drops | 
| `gorgon pcap <start|stop>` | Stream live switched L2 Ethernet frames to a standard `.pcap` capture file | 

### Snapshots, L2 Chaos, PCAP & Telemetry Examples

```
# Push an instant live QMP snapshot, mutate guest state, and pop back in <300ms
gorgon snapshot push obsd80
gorgon ssh obsd80 -c "rm -rf /tmp/test-state"
gorgon snapshot pop obsd80

# Inject 25ms latency (+/- 5ms jitter), 2.5% packet loss, and blackhole TCP :9944 on obsd80
gorgon chaos set --network mesh-lan --vm obsd80 --delay-ms 25 --jitter-ms 5 --loss-pct 2.5 --drop-tcp 9944
gorgon chaos status
gorgon chaos clear --network mesh-lan

# Capture switched L2 Ethernet frames (including jumbo frames) to a Wireshark/tcpdump .pcap file
gorgon pcap start --network mesh-lan --out ./mesh-lan.pcap
gorgon pcap stop --network mesh-lan

# Query QMP per-disk read/write ops & bytes alongside L2 switch protocol counters as JSON
gorgon stats --json

# Inspect boot loader and kernel console output with ANSI screen-wipe sequences stripped
gorgon console illumos --log

```

## Environment Variables

| Variable | Default | Purpose | 
| ----- | ----- | ----- | 
| `GORGON_HOME` | `~/.gorgon.d` | Root directory for cached `boxes/`, lab SSH `keys/`, and global machine index | 
| `GORGON_CWD` | Current directory | Override workspace directory lookup for `gorgon.yaml` | 
| `GORGON_BOOT_TIMEOUT` | `5m` | Maximum duration `gorgon up` waits for guest SSH readiness (e.g. `90s`, `180s`) | 
| `GORGON_OPENBSD_MIRROR` | `https://cdn.openbsd.org/pub/OpenBSD` | Mirror used when downloading and signify-verifying OpenBSD autoinstall media | 
| `GORGON_VAGRANT_API` | `https://vagrantcloud.com` | Base URL for HCP Vagrant Registry API v2 box metadata queries | 
| `GORGON_QEMU_BIN` | Auto-detected | Override QEMU system emulator binary path | 
| `GORGON_QEMU_IMG` | `qemu-img` | Override `qemu-img` binary path | 
| `GORGON_SSH_BIN` | `ssh` | Override OpenSSH client binary path | 
| `GORGON_RSYNC_BIN` | `rsync` | Override `rsync` binary path | 
| `GORGON_BOOTSTRAP_KEY` | Auto-discovered | Additional SSH private key tried during first-boot key rotation on imported boxes | 

## Verification & Acceptance Testbed

Run formatting, `CGO_ENABLED=0` dependency graph checks across all 5 OS/arch targets, secret/key hygiene checks, multi-target `go vet`, unit tests, and the race detector:

```
make check

```

To run the full live multi-OS hypervisor acceptance suite (booting Linux `amd64` + `arm64` UEFI, OpenBSD `8.0`, jumbo-frame L2 switching, QMP/UEFI snapshot rollback, chaos controls, and leak-free teardown) under an unprivileged account:

```
./testbed/bootstrap.sh test

```

## License

Released under the [MIT License](LICENSE).
