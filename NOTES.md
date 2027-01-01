# gorgon Operational Notes

Companion notes to [`README.md`](README.md).

## 1. Built-in Vendor Box Catalog (`gorgon box catalog`)

Shorthand aliases (`bento/rockylinux-9`, `generic/debian12`, `devuan/6`, `ubuntu/24.04`, `freebsd/14`, `openbsd/8`, etc.) resolve automatically to their canonical vendor-direct recipes:

| Box Name | Arch | OS Family | Firmware | Upstream Verification |
| :--- | :--- | :--- | :--- | :--- |
| `rockylinux/9` | `amd64`, `arm64` | `el` | `bios` / `uefi` | Upstream `CHECKSUM` (SHA-256) |
| `almalinux/9` | `amd64`, `arm64` | `el` | `bios` / `uefi` | Upstream `CHECKSUM` (SHA-256) |
| `centos/stream9` | `amd64`, `arm64` | `el` | `bios` / `uefi` | Upstream `SHA256SUM` |
| `debian/bookworm64` | `amd64` | `debian` | `bios` | Upstream `SHA512SUMS` |
| `debian/bookworm-arm64` | `arm64` | `debian` | `uefi` | Upstream `SHA512SUMS` |
| `debian/trixie64` | `amd64` | `debian` | `bios` | Upstream `SHA512SUMS` |
| `debian/trixie-arm64` | `arm64` | `debian` | `uefi` | Upstream `SHA512SUMS` |
| `devuan/excalibur64` | `amd64` | `debian` | `bios` | Pinned + upstream `SHA256SUMS.txt` + unattended `sysvinit` preseed |
| `ubuntu/noble64` | `amd64` | `debian` | `bios` | Upstream `SHA256SUMS` |
| `ubuntu/noble-arm64` | `arm64` | `debian` | `uefi` | Upstream `SHA256SUMS` |
| `opensuse/leap-15.6` | `amd64`, `arm64` | `suse` | `bios` / `uefi` | Upstream `.sha256` sidecar |
| `archlinux/cloud` | `amd64` | `arch` | `bios` | Upstream `.SHA256` sidecar |
| `freebsd/14.5-zfs` | `amd64` | `freebsd` | `bios` | Upstream `CHECKSUM.SHA256` (`.qcow2.xz`) |
| `freebsd/15.2-zfs` | `amd64` | `freebsd` | `bios` | Upstream `CHECKSUM.SHA256` (`.qcow2.xz`) |
| `openbsd/8.0` | `amd64` | `openbsd` | `bios` | Embedded Ed25519 `signify` (`SHA256.sig`) + serial autoinstall |

## 2. Importing Vagrant `.box`, OVF, & Local Disk Images

`gorgon box add` unpacks `libvirt`, `qemu`, and `virtualbox` archives, converts VMDK/VDI/raw disks to `qcow2`, and maps guest storage (`virtio`, `lsi`, `scsi`, `sata`, `nvme`) and NIC (`virtio-net-pci`, `e1000`) descriptors:

```sh
# Pull and convert from HCP Vagrant Registry
gorgon box add --vagrant generic/freebsd14
gorgon box add --vagrant generic/dragonflybsd6
gorgon box add --vagrant generic/netbsd9
gorgon box add --vagrant generic/alpine319 --provider virtualbox vbox/alpine319

# Import local disk images or .box archives
gorgon box add --file ./openindiana-hipster.box --os-family illumos openindiana/hipster
gorgon box add --file ./9front.amd64.qcow2 --os-family plan9 9front/amd64
```

## 3. Polyglot Multi-OS `gorgon.yaml` Example

Runs Linux (`amd64`, non-`systemd` `sysvinit`, and cross-arch `arm64` UEFI), OpenBSD, FreeBSD ZFS, OpenIndiana (illumos), and 9front (Plan 9) over a shared 9000-MTU L2 segment:

```yaml
version: 1
name: polyglot-unix-lab

limits:
  max_memory_mb: 11264
  max_cpus: 12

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

  devuan6:
    hostname: devuan6-node
    box: devuan/excalibur64
    cpus: 1
    memory: 1024
    nics:
      - network: mesh-lan
        ip: 10.241.10.16/24
    provision:
      - type: shell
        privileged: true
        inline: "ps -p 1 -o comm= && ip -4 addr show eth1"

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

## 4. Snapshots, L2 Fault Injection, PCAP & Telemetry

```sh
# Push a live QMP snapshot, mutate guest state, and pop back
gorgon snapshot push obsd80
gorgon ssh obsd80 -c "rm -rf /tmp/test-state"
gorgon snapshot pop obsd80

# Inject 25ms latency (+/- 5ms jitter), 2.5% packet loss, and blackhole TCP :9944 on obsd80
gorgon chaos set --network mesh-lan --vm obsd80 --delay-ms 25 --jitter-ms 5 --loss-pct 2.5 --drop-tcp 9944
gorgon chaos status
gorgon chaos clear --network mesh-lan

# Stream switched L2 frames (including jumbo frames) to a standard .pcap file
gorgon pcap start --network mesh-lan --out ./mesh-lan.pcap
gorgon pcap stop --network mesh-lan

# Dump QMP block I/O and L2 switch frame counters as JSON
gorgon stats --json

# Read sanitized guest serial console boot output
gorgon console illumos --log
```

## 5. CLI & Environment Reference

| Command | Description |
| :--- | :--- |
| `gorgon init [box] [-f] [-m]` | Create a starter `gorgon.yaml` in the current directory |
| `gorgon validate` | Validate `gorgon.yaml` schema, limits, and referenced file paths |
| `gorgon doctor [--json]` | Inspect QEMU binaries, `kvm`/`hvf` access, UEFI firmware, and host tools |
| `gorgon up [vm...] [--no-provision]` | Boot and provision declared machines (spawning `_switchd` for L2 networks) |
| `gorgon provision [vm...] [--provision-with name]` | Execute `file` and `shell` provisioners on running machines |
| `gorgon ssh [vm] [-c cmd] [-- extra]` | Connect to a running machine via OpenSSH |
| `gorgon ssh-config [vm...] [--host alias]` | Emit OpenSSH `Host` configuration blocks for `ssh -F` / `scp -F` |
| `gorgon console [vm] [--log] [--raw]` | Attach to guest `serial.sock` (`Ctrl+]` to detach) or dump sanitized `serial.log` |
| `gorgon status [vm...] [--json]` | Show workspace VM state, SSH port, and primary L2 IP |
| `gorgon global-status [--prune] [--json]` | List active Gorgon VMs across all workspaces for the current user |
| `gorgon port [vm] [--guest port]` | Display `guest => host` forwarded port mappings |
| `gorgon rsync [vm...]` | Synchronize `type: rsync` shared folders to running guests |
| `gorgon halt [vm...] [-f]` | Shut down VMs via QMP `system_powerdown` (or force stop with `-f`) |
| `gorgon reload [vm...] [--provision]` | Restart VMs and apply updated `gorgon.yaml` hardware/network settings |
| `gorgon destroy [vm...] [-f]` | Terminate VMs, delete CoW overlays/sockets, and stop idle `_switchd` |
| `gorgon snapshot <save\|restore\|list\|delete\|push\|pop>` | Manage live QMP snapshots (BIOS) and `qemu-img` + UEFI NVRAM snapshots |
| `gorgon box <list\|catalog\|add\|remove>` | Inspect, pull, convert, or remove cached base images |
| `gorgon stats [vm...] [--json] [--reset]` | Query QMP `query-blockstats` and L2 switch byte/frame/drop counters |
| `gorgon chaos <set\|clear\|status>` | Inject or clear L2 switch latency, jitter, packet loss, or TCP/UDP port drops |
| `gorgon pcap <start\|stop>` | Capture switched L2 Ethernet frames to a `.pcap` file |

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `GORGON_HOME` | `~/.gorgon.d` | Root directory for cached `boxes/`, SSH `keys/`, and global machine index |
| `GORGON_CWD` | Current directory | Override workspace directory lookup for `gorgon.yaml` |
| `GORGON_BOOT_TIMEOUT` | `5m` | Maximum duration `gorgon up` waits for guest SSH readiness |
| `GORGON_DEVUAN_MIRROR` | `https://files.devuan.org` | Mirror used for Devuan (`Excalibur`) installer ISO and `SHA256SUMS.txt` |
| `GORGON_DEVUAN_APT_HOST` | `deb.devuan.org` | APT mirror hostname used during unattended Devuan preseed install |
| `GORGON_DEVUAN_APT_DIR` | `/merged` | APT mirror base directory used during unattended Devuan preseed install |
| `GORGON_OPENBSD_MIRROR` | `https://cdn.openbsd.org/pub/OpenBSD` | Mirror used for OpenBSD autoinstall media and `SHA256.sig` |
| `GORGON_VAGRANT_API` | `https://vagrantcloud.com` | Base URL for HCP Vagrant Registry API v2 queries |
| `GORGON_QEMU_BIN` | Auto-detected | Override QEMU system emulator binary path |
| `GORGON_QEMU_IMG` | `qemu-img` | Override `qemu-img` binary path |
| `GORGON_SSH_BIN` | `ssh` | Override OpenSSH client binary path |
| `GORGON_RSYNC_BIN` | `rsync` | Override `rsync` binary path |
| `GORGON_BOOTSTRAP_KEY` | Auto-discovered | Extra SSH private key tried during first-boot key rotation on imported boxes |