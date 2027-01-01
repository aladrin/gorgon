<p align="center"><img src="gorgon.png" alt="Gorgon" width="680"></p>

# gorgon

Unprivileged QEMU virtual machine runner (`kvm`, `hvf`, and cross-architecture `tcg`) with thin `qcow2` overlays, QMP UNIX control sockets, and a built-in userland L2 Ethernet switch (`_switchd`). Boots Linux (`systemd` and `sysvinit`), the 4.4BSD descendants (OpenBSD, FreeBSD, NetBSD, DragonFly BSD), Bill Joy's SunOS lineage (illumos), and Bell Labs' Plan 9 (`9front`) side by side—letting forty years of Unix cousins exchange jumbo frames without trusting any of them with `root` on the host.

**Status:** Active lab tooling.

## Architecture

`gorgon` compiles to a single Go binary managing multi-VM lab topologies declared in `gorgon.yaml` without `libvirtd`, kernel bridge modules, or `CAP_NET_ADMIN`:

* **Hypervisor & Disks:** Spawns `qemu-system-x86_64` and `qemu-system-aarch64` directly under the invoking user account with per-VM QMP sockets, Copy-on-Write `qcow2` overlays backed by `~/.gorgon.d/boxes`, live QMP `savevm`/`loadvm` snapshots (SeaBIOS) or `qemu-img` + `efivars.fd` snapshots (UEFI), and automatic loopback SSH port allocation.
* **Userland L2 Switch (`_switchd`):** Connects guests across isolated L2 segments supporting 9000-byte jumbo frames, `.pcap` wire capture (`gorgon pcap`), frame counters (`gorgon stats`), and deterministic L2 fault injection (`gorgon chaos` for latency, jitter, packet loss, and port blackholing).
* **Seed & Box Bootstrap:** Builds in-memory ISO9660/Rock Ridge `cidata.iso` seeds for Linux `cloud-init`, Devuan `sysvinit`, and FreeBSD `nuageinit`, verifies Devuan installer ISOs against upstream SHA-256 manifests and OpenBSD `install80.img` releases against embedded Ed25519 `signify(1)` keys for unattended autoinstall, and imports Vagrant `.box` / VirtualBox OVF / VMDK images.

## Host Requirements & Build

| Component | Binaries / Files | Notes |
| :--- | :--- | :--- |
| **QEMU** | `qemu-system-x86_64`, `qemu-system-aarch64`, `qemu-img` | `kvm` group membership on Linux (`/dev/kvm`); `hvf` on macOS |
| **UEFI Firmware** | `OVMF_CODE.fd`, `AAVMF_CODE.fd` / `edk2-aarch64-code.fd` | Required for `arm64` and `firmware: uefi` guests |
| **SSH & Sync** | `ssh`, `ssh-keygen`, `rsync`, `xz` | Guest provisioning, `rsync` shared folders, and `.qcow2.xz` extraction |

```sh
git clone https://github.com/aladrin/gorgon.git
cd gorgon
make build
sudo make install   # installs /usr/local/bin/gorgon
gorgon doctor
```

## Quick Start & `gorgon.yaml`

```sh
mkdir lab && cd lab
gorgon init rockylinux/9
gorgon up
gorgon ssh -c "uname -a && id"
gorgon status
gorgon destroy -f
```

Minimal two-node Linux and OpenBSD topology over a 9000-MTU L2 switch:

```yaml
version: 1
name: unix-lab

networks:
  mesh-lan:
    subnet: 10.241.10.0/24
    mtu: 9000

machines:
  rocky9:
    primary: true
    box: rockylinux/9
    cpus: 2
    memory: 1536
    nics:
      - network: mesh-lan
        ip: 10.241.10.11/24

  obsd80:
    box: openbsd/8.0
    cpus: 1
    memory: 1024
    nics:
      - network: mesh-lan
        ip: 10.241.10.12/24
```

## Subcommands

* **Lifecycle:** `init`, `validate`, `doctor`, `up`, `provision`, `reload`, `halt`, `destroy`, `status`, `global-status`
* **Access & Sync:** `ssh`, `ssh-config`, `console` (`Ctrl+]` to detach, `--log` for ANSI-stripped serial log), `port`, `rsync`
* **Images & State:** `box <list|catalog|add|remove>`, `snapshot <save|restore|list|delete|push|pop>`
* **Switch & Telemetry:** `stats [--json]`, `chaos <set|clear|status>`, `pcap <start|stop>`

See [`NOTES.md`](NOTES.md) for the built-in vendor box catalog, Vagrant/OVF import examples, polyglot multi-OS manifest (`amd64`, `arm64`, `sysvinit`, BSD, illumos, `9front`), `chaos`/`pcap` commands, and `GORGON_*` environment variables. Multi-OS acceptance tests run under [`testbed/bootstrap.sh`](testbed/bootstrap.sh).

## Limitations & BUGS

* **User-mode NAT & loopback ports:** Management SSH rides QEMU user-mode networking (`slirp`/socket forwarding) on automatically assigned high localhost ports; inter-VM east-west traffic should use declared `networks:` L2 NICs.
* **UEFI snapshot mode:** Live QMP `savevm` applies to SeaBIOS guests; UEFI guests (`arm64` and `firmware: uefi`) snapshot offline via `qemu-img snapshot` paired with `efivars.fd` NVRAM copies.
* **BUGS:** `_switchd` forwards L2 frames in user space for lab determinism and fault injection, not line-rate packet heroics. `9front` guests attach via `serial.sock` rather than `sshd`, as Pike and Ritchie intended.

## License

MIT — see [`LICENSE`](LICENSE).