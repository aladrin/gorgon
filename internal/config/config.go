package config

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	ErrManifestNotFound = errors.New("config: gorgon.yaml not found in current or parent directories")
	ErrInvalidConfig    = errors.New("config: invalid gorgon.yaml")

	identRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
)

// ManifestNames lists recognized project manifest filenames in priority order.
var ManifestNames = []string{"gorgon.yaml", "gorgon.yml"}

const (
	// DefaultSSHUser is the default guest login account for native Gorgon boxes.
	DefaultSSHUser = "gorgon"

	// DefaultSyncedFolder is the default guest mount destination for project synced folders.
	DefaultSyncedFolder = "/gorgon"
)

// Config represents a loaded and normalized gorgon.yaml workspace manifest.
type Config struct {
	Version       int                    `yaml:"version,omitempty" json:"version,omitempty"`
	Name          string                 `yaml:"name,omitempty" json:"name,omitempty"`
	Box           string                 `yaml:"box,omitempty" json:"box,omitempty"`
	Arch          string                 `yaml:"arch,omitempty" json:"arch,omitempty"`
	CPUs          int                    `yaml:"cpus,omitempty" json:"cpus,omitempty"`
	Memory        int                    `yaml:"memory,omitempty" json:"memory,omitempty"`
	DiskGB        int                    `yaml:"disk_gb,omitempty" json:"disk_gb,omitempty"`
	DiskBus       string                 `yaml:"disk_bus,omitempty" json:"disk_bus,omitempty"`
	IOMode        string                 `yaml:"io_mode,omitempty" json:"io_mode,omitempty"`
	Firmware      string                 `yaml:"firmware,omitempty" json:"firmware,omitempty"`
	MachineType   string                 `yaml:"machine_type,omitempty" json:"machine_type,omitempty"`
	MgmtNICModel  string                 `yaml:"mgmt_nic_model,omitempty" json:"mgmt_nic_model,omitempty"`
	SerialMode    string                 `yaml:"serial_mode,omitempty" json:"serial_mode,omitempty"`
	Limits        ResourceLimits         `yaml:"limits,omitempty" json:"limits,omitempty"`
	SSH           SSHConfig              `yaml:"ssh,omitempty" json:"ssh,omitempty"`
	SyncedFolders []SyncedFolder         `yaml:"synced_folders,omitempty" json:"synced_folders,omitempty"`
	Networks      map[string]NetworkSpec `yaml:"networks,omitempty" json:"networks,omitempty"`
	Boxes         map[string]BoxSpec     `yaml:"boxes,omitempty" json:"boxes,omitempty"`
	Provision     []ProvisionSpec        `yaml:"provision,omitempty" json:"provision,omitempty"`
	Machines      map[string]MachineSpec `yaml:"machines,omitempty" json:"machines,omitempty"`

	ManifestPath string   `yaml:"-" json:"-"`
	ProjectDir   string   `yaml:"-" json:"-"`
	MachineOrder []string `yaml:"-" json:"-"`
}

// ResourceLimits enforces optional swapless-host RAM and vCPU ceilings across all active machines.
type ResourceLimits struct {
	MaxMemoryMB int `yaml:"max_memory_mb,omitempty" json:"max_memory_mb,omitempty"`
	MaxCPUs     int `yaml:"max_cpus,omitempty" json:"max_cpus,omitempty"`
}

// SSHConfig configures guest SSH credentials, wait behavior, and key injection.
type SSHConfig struct {
	Username            string   `yaml:"username,omitempty" json:"username,omitempty"`
	UsernameExplicit    bool     `yaml:"-" json:"-"`
	Port                int      `yaml:"port,omitempty" json:"port,omitempty"`
	Wait                *bool    `yaml:"wait,omitempty" json:"wait,omitempty"`
	InsertKey           *bool    `yaml:"insert_key,omitempty" json:"insert_key,omitempty"`
	AuthorizeRoot       *bool    `yaml:"authorize_root,omitempty" json:"authorize_root,omitempty"`
	ForwardAgent        bool     `yaml:"forward_agent,omitempty" json:"forward_agent,omitempty"`
	ExtraAuthorizedKeys []string `yaml:"extra_authorized_keys,omitempty" json:"extra_authorized_keys,omitempty"`
}

// SyncedFolder configures host-to-guest directory synchronization (rsync or QEMU 9p).
type SyncedFolder struct {
	Source      string `yaml:"source,omitempty" json:"source,omitempty"`
	Destination string `yaml:"destination,omitempty" json:"destination,omitempty"`
	Type        string `yaml:"type,omitempty" json:"type,omitempty"`
	Disabled    bool   `yaml:"disabled,omitempty" json:"disabled,omitempty"`
}

// NetworkSpec defines an isolated L2 switch domain or optional host bridge attachment.
type NetworkSpec struct {
	Subnet string `yaml:"subnet,omitempty" json:"subnet,omitempty"`
	MTU    int    `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	Mode   string `yaml:"mode,omitempty" json:"mode,omitempty"`
	Bridge string `yaml:"bridge,omitempty" json:"bridge,omitempty"`
}

// BoxSpec declares a custom or overridden upstream OS image source.
type BoxSpec struct {
	URL           string `yaml:"url,omitempty" json:"url,omitempty"`
	SHA256        string `yaml:"sha256,omitempty" json:"sha256,omitempty"`
	SignifyPub    string `yaml:"signify_pub,omitempty" json:"signify_pub,omitempty"`
	SignifySigURL string `yaml:"signify_sig_url,omitempty" json:"signify_sig_url,omitempty"`
	OSFamily      string `yaml:"os_family,omitempty" json:"os_family,omitempty"`
	Arch          string `yaml:"arch,omitempty" json:"arch,omitempty"`
	Format        string `yaml:"format,omitempty" json:"format,omitempty"`
	Firmware      string `yaml:"firmware,omitempty" json:"firmware,omitempty"`
	DiskBus       string `yaml:"disk_bus,omitempty" json:"disk_bus,omitempty"`
	NICModel      string `yaml:"nic_model,omitempty" json:"nic_model,omitempty"`
	MachineType   string `yaml:"machine_type,omitempty" json:"machine_type,omitempty"`
	Provider      string `yaml:"provider,omitempty" json:"provider,omitempty"`
}

// MachineSpec describes one virtual machine inside a gorgon lab.
type MachineSpec struct {
	Hostname       string            `yaml:"hostname,omitempty" json:"hostname,omitempty"`
	Primary        bool              `yaml:"primary,omitempty" json:"primary,omitempty"`
	Autostart      *bool             `yaml:"autostart,omitempty" json:"autostart,omitempty"`
	Box            string            `yaml:"box,omitempty" json:"box,omitempty"`
	Arch           string            `yaml:"arch,omitempty" json:"arch,omitempty"`
	CPUs           int               `yaml:"cpus,omitempty" json:"cpus,omitempty"`
	Memory         int               `yaml:"memory,omitempty" json:"memory,omitempty"`
	DiskGB         int               `yaml:"disk_gb,omitempty" json:"disk_gb,omitempty"`
	DiskBus        string            `yaml:"disk_bus,omitempty" json:"disk_bus,omitempty"`
	IOMode         string            `yaml:"io_mode,omitempty" json:"io_mode,omitempty"`
	Firmware       string            `yaml:"firmware,omitempty" json:"firmware,omitempty"`
	MachineType    string            `yaml:"machine_type,omitempty" json:"machine_type,omitempty"`
	MgmtNICModel   string            `yaml:"mgmt_nic_model,omitempty" json:"mgmt_nic_model,omitempty"`
	SerialMode     string            `yaml:"serial_mode,omitempty" json:"serial_mode,omitempty"`
	CPUModel       string            `yaml:"cpu_model,omitempty" json:"cpu_model,omitempty"`
	ExtraQEMUArgs  []string          `yaml:"extra_qemu_args,omitempty" json:"extra_qemu_args,omitempty"`
	SSH            *SSHConfig        `yaml:"ssh,omitempty" json:"ssh,omitempty"`
	Disks          []DiskSpec        `yaml:"disks,omitempty" json:"disks,omitempty"`
	NICs           []NICSpec         `yaml:"nics,omitempty" json:"nics,omitempty"`
	ForwardedPorts []PortForwardSpec `yaml:"forwarded_ports,omitempty" json:"forwarded_ports,omitempty"`
	SyncedFolders  []SyncedFolder    `yaml:"synced_folders,omitempty" json:"synced_folders,omitempty"`
	Provision      []ProvisionSpec   `yaml:"provision,omitempty" json:"provision,omitempty"`
}

// DiskSpec declares an extra scratch block device attached to a machine.
type DiskSpec struct {
	Name   string `yaml:"name" json:"name"`
	SizeGB int    `yaml:"size_gb" json:"size_gb"`
	Format string `yaml:"format,omitempty" json:"format,omitempty"`
	Bus    string `yaml:"bus,omitempty" json:"bus,omitempty"`
	Serial string `yaml:"serial,omitempty" json:"serial,omitempty"`
}

// NICSpec attaches a machine network interface to a declared network.
type NICSpec struct {
	Network string   `yaml:"network" json:"network"`
	IP      string   `yaml:"ip,omitempty" json:"ip,omitempty"`
	Gateway string   `yaml:"gateway,omitempty" json:"gateway,omitempty"`
	DNS     []string `yaml:"dns,omitempty" json:"dns,omitempty"`
	MAC     string   `yaml:"mac,omitempty" json:"mac,omitempty"`
	Model   string   `yaml:"model,omitempty" json:"model,omitempty"`
	MTU     int      `yaml:"mtu,omitempty" json:"mtu,omitempty"`
}

// PortForwardSpec maps a loopback/host port to a guest port over QEMU user-mode networking.
type PortForwardSpec struct {
	Guest       int    `yaml:"guest" json:"guest"`
	Host        int    `yaml:"host" json:"host"`
	HostIP      string `yaml:"host_ip,omitempty" json:"host_ip,omitempty"`
	Protocol    string `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	AutoCorrect bool   `yaml:"auto_correct,omitempty" json:"auto_correct,omitempty"`
}

// ProvisionSpec configures a guest shell or file provisioner step.
type ProvisionSpec struct {
	Name        string            `yaml:"name,omitempty" json:"name,omitempty"`
	Type        string            `yaml:"type" json:"type"`
	Run         string            `yaml:"run,omitempty" json:"run,omitempty"`
	Privileged  *bool             `yaml:"privileged,omitempty" json:"privileged,omitempty"`
	Inline      string            `yaml:"inline,omitempty" json:"inline,omitempty"`
	Path        string            `yaml:"path,omitempty" json:"path,omitempty"`
	Args        []string          `yaml:"args,omitempty" json:"args,omitempty"`
	Env         map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
	Source      string            `yaml:"source,omitempty" json:"source,omitempty"`
	Sources     []string          `yaml:"sources,omitempty" json:"sources,omitempty"`
	Destination string            `yaml:"destination,omitempty" json:"destination,omitempty"`
}

// FindManifest resolves gorgon.yaml from explicitPath or walks upward from startDir / $GORGON_CWD.
func FindManifest(explicitPath, startDir string) (string, error) {
	if strings.TrimSpace(explicitPath) != "" {
		abs, err := filepath.Abs(explicitPath)
		if err != nil {
			return "", err
		}
		st, err := os.Stat(abs)
		if err != nil {
			return "", err
		}
		if !st.IsDir() {
			return abs, nil
		}
		for _, candidate := range ManifestNames {
			p := filepath.Join(abs, candidate)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, nil
			}
		}
		return "", fmt.Errorf("%w in %s", ErrManifestNotFound, abs)
	}

	dir := strings.TrimSpace(os.Getenv("GORGON_CWD"))
	if dir == "" {
		dir = startDir
	}
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return "", err
		}
	}
	cur, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}

	for {
		for _, candidate := range ManifestNames {
			p := filepath.Join(cur, candidate)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p, nil
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return "", ErrManifestNotFound
}

// LoadFile reads, parses, normalizes, and validates a gorgon.yaml manifest from disk.
func LoadFile(manifestPath string, checkFiles bool) (*Config, error) {
	absPath, err := filepath.Abs(manifestPath)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}
	return Parse(raw, absPath, checkFiles)
}

// Parse decodes raw YAML bytes with KnownFields(true), applies workspace defaults, and validates.
func Parse(raw []byte, manifestPath string, checkFiles bool) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}

	if manifestPath != "" {
		abs, err := filepath.Abs(manifestPath)
		if err != nil {
			return nil, err
		}
		cfg.ManifestPath = abs
		cfg.ProjectDir = filepath.Dir(abs)
	} else {
		wd, _ := os.Getwd()
		cfg.ProjectDir = wd
	}

	cfg.normalize()
	if err := cfg.Validate(checkFiles); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) normalize() {
	if c.Version == 0 {
		c.Version = 1
	}
	if strings.TrimSpace(c.Name) == "" {
		base := filepath.Base(c.ProjectDir)
		if base == "" || base == "." || base == "/" {
			base = "gorgon-lab"
		}
		c.Name = sanitizeIdent(base)
	}
	if c.CPUs == 0 {
		c.CPUs = 1
	}
	if c.Memory == 0 {
		c.Memory = 1024
	}
	if strings.TrimSpace(c.DiskBus) == "" {
		c.DiskBus = "auto"
	} else {
		c.DiskBus = strings.ToLower(strings.TrimSpace(c.DiskBus))
	}
	if strings.TrimSpace(c.IOMode) == "" {
		c.IOMode = "auto"
	}
	if strings.TrimSpace(c.Firmware) == "" {
		c.Firmware = "auto"
	}
	if strings.TrimSpace(c.MachineType) == "" {
		c.MachineType = "auto"
	} else {
		c.MachineType = strings.ToLower(strings.TrimSpace(c.MachineType))
	}
	if strings.TrimSpace(c.MgmtNICModel) == "" {
		c.MgmtNICModel = "auto"
	} else {
		c.MgmtNICModel = strings.ToLower(strings.TrimSpace(c.MgmtNICModel))
	}
	if strings.TrimSpace(c.SerialMode) == "" {
		c.SerialMode = "auto"
	} else {
		c.SerialMode = strings.ToLower(strings.TrimSpace(c.SerialMode))
	}

	c.SSH = mergeSSH(SSHConfig{}, &c.SSH)

	for netName, n := range c.Networks {
		if strings.TrimSpace(n.Mode) == "" {
			n.Mode = "l2"
		}
		if n.MTU == 0 {
			n.MTU = 1500
		}
		c.Networks[netName] = n
	}

	// Single-VM shorthand: synthesize "default" machine when top-level box is present and machines is empty.
	if len(c.Machines) == 0 && strings.TrimSpace(c.Box) != "" {
		c.Machines = map[string]MachineSpec{
			"default": {
				Hostname: c.Name,
				Primary:  true,
			},
		}
	}

	names := make([]string, 0, len(c.Machines))
	for name := range c.Machines {
		names = append(names, name)
	}
	sort.Strings(names)

	// Place any explicit primary machine first in MachineOrder while keeping remaining machines alphabetical.
	sort.SliceStable(names, func(i, j int) bool {
		mi := c.Machines[names[i]]
		mj := c.Machines[names[j]]
		if mi.Primary != mj.Primary {
			return mi.Primary
		}
		return names[i] < names[j]
	})
	c.MachineOrder = names

	for _, name := range names {
		m := c.Machines[name]
		if strings.TrimSpace(m.Hostname) == "" {
			m.Hostname = name
		}
		if m.Autostart == nil {
			t := true
			m.Autostart = &t
		}
		if strings.TrimSpace(m.Box) == "" {
			m.Box = c.Box
		}
		if strings.TrimSpace(m.Arch) == "" {
			if strings.TrimSpace(c.Arch) != "" {
				m.Arch = c.Arch
			} else {
				m.Arch = inferArch(m.Box, c.Boxes)
			}
		}
		if m.CPUs == 0 {
			m.CPUs = c.CPUs
		}
		if m.Memory == 0 {
			m.Memory = c.Memory
		}
		if m.DiskGB == 0 {
			m.DiskGB = c.DiskGB
		}
		if strings.TrimSpace(m.DiskBus) == "" {
			m.DiskBus = c.DiskBus
		} else {
			m.DiskBus = strings.ToLower(strings.TrimSpace(m.DiskBus))
		}
		if strings.TrimSpace(m.IOMode) == "" {
			m.IOMode = c.IOMode
		}
		if strings.TrimSpace(m.Firmware) == "" {
			m.Firmware = c.Firmware
		}
		if strings.TrimSpace(m.MachineType) == "" {
			m.MachineType = c.MachineType
		} else {
			m.MachineType = strings.ToLower(strings.TrimSpace(m.MachineType))
		}
		if strings.TrimSpace(m.MgmtNICModel) == "" {
			m.MgmtNICModel = c.MgmtNICModel
		} else {
			m.MgmtNICModel = strings.ToLower(strings.TrimSpace(m.MgmtNICModel))
		}
		if strings.TrimSpace(m.SerialMode) == "" {
			m.SerialMode = c.SerialMode
		} else {
			m.SerialMode = strings.ToLower(strings.TrimSpace(m.SerialMode))
		}

		mergedSSH := mergeSSH(c.SSH, m.SSH)
		m.SSH = &mergedSSH

		if len(m.SyncedFolders) == 0 {
			if len(c.SyncedFolders) > 0 {
				m.SyncedFolders = append([]SyncedFolder(nil), c.SyncedFolders...)
			} else {
				m.SyncedFolders = []SyncedFolder{
					{Source: ".", Destination: DefaultSyncedFolder, Type: "rsync"},
				}
			}
		}
		for i := range m.SyncedFolders {
			sf := &m.SyncedFolders[i]
			if !sf.Disabled {
				if strings.TrimSpace(sf.Source) == "" {
					sf.Source = "."
				}
				if strings.TrimSpace(sf.Destination) == "" {
					sf.Destination = DefaultSyncedFolder
				}
				if strings.TrimSpace(sf.Type) == "" {
					sf.Type = "rsync"
				}
			}
		}

		for i := range m.Disks {
			d := &m.Disks[i]
			if strings.TrimSpace(d.Format) == "" {
				d.Format = "qcow2"
			}
			if strings.TrimSpace(d.Bus) == "" {
				d.Bus = "virtio"
			} else {
				d.Bus = strings.ToLower(strings.TrimSpace(d.Bus))
			}
		}

		for i := range m.NICs {
			nic := &m.NICs[i]
			if strings.TrimSpace(nic.MAC) == "" {
				nic.MAC = DeterministicMAC(c.Name, name, i)
			} else {
				nic.MAC = strings.ToLower(strings.TrimSpace(nic.MAC))
			}
			if strings.TrimSpace(nic.Model) == "" {
				nic.Model = "virtio-net-pci"
			} else {
				nic.Model = strings.ToLower(strings.TrimSpace(nic.Model))
			}
			if nic.MTU == 0 {
				if nw, ok := c.Networks[nic.Network]; ok && nw.MTU > 0 {
					nic.MTU = nw.MTU
				} else {
					nic.MTU = 1500
				}
			}
		}

		for i := range m.ForwardedPorts {
			pf := &m.ForwardedPorts[i]
			if strings.TrimSpace(pf.HostIP) == "" {
				pf.HostIP = "127.0.0.1"
			}
			if strings.TrimSpace(pf.Protocol) == "" {
				pf.Protocol = "tcp"
			}
		}

		combinedProv := make([]ProvisionSpec, 0, len(c.Provision)+len(m.Provision))
		combinedProv = append(combinedProv, c.Provision...)
		combinedProv = append(combinedProv, m.Provision...)
		for i := range combinedProv {
			normalizeProvision(&combinedProv[i], i)
		}
		m.Provision = combinedProv

		c.Machines[name] = m
	}
}

// Validate enforces schema invariants, network/NIC references, host resource ceilings, and optional file existence.
func (c *Config) Validate(checkFiles bool) error {
	if c.Version != 1 {
		return fmt.Errorf("%w: unsupported version %d (expected 1)", ErrInvalidConfig, c.Version)
	}
	if !identRe.MatchString(c.Name) {
		return fmt.Errorf("%w: invalid project name %q", ErrInvalidConfig, c.Name)
	}
	if len(c.Machines) == 0 {
		return fmt.Errorf("%w: at least one machine (or top-level box) is required", ErrInvalidConfig)
	}

	for netName, nw := range c.Networks {
		if !identRe.MatchString(netName) {
			return fmt.Errorf("%w: invalid network name %q", ErrInvalidConfig, netName)
		}
		switch nw.Mode {
		case "l2", "bridge":
		default:
			return fmt.Errorf("%w: network %q: unsupported mode %q (expected l2 or bridge)", ErrInvalidConfig, netName, nw.Mode)
		}
		if nw.Mode == "bridge" && strings.TrimSpace(nw.Bridge) == "" {
			return fmt.Errorf("%w: network %q: mode=bridge requires bridge interface name", ErrInvalidConfig, netName)
		}
		if nw.MTU < 576 || nw.MTU > 9216 {
			return fmt.Errorf("%w: network %q: mtu %d outside 576..9216", ErrInvalidConfig, netName, nw.MTU)
		}
		if strings.TrimSpace(nw.Subnet) != "" {
			if _, err := netip.ParsePrefix(nw.Subnet); err != nil {
				return fmt.Errorf("%w: network %q: invalid subnet %q: %v", ErrInvalidConfig, netName, nw.Subnet, err)
			}
		}
	}

	totalRAM := 0
	totalCPUs := 0
	primaryCount := 0

	for _, name := range c.MachineOrder {
		if !identRe.MatchString(name) {
			return fmt.Errorf("%w: invalid machine name %q", ErrInvalidConfig, name)
		}
		m := c.Machines[name]
		if m.Primary {
			primaryCount++
		}
		if strings.TrimSpace(m.Box) == "" {
			return fmt.Errorf("%w: machine %q: box is required", ErrInvalidConfig, name)
		}
		switch m.Arch {
		case "amd64", "arm64":
		default:
			return fmt.Errorf("%w: machine %q: unsupported arch %q (expected amd64 or arm64)", ErrInvalidConfig, name, m.Arch)
		}
		if m.CPUs <= 0 || m.CPUs > 256 {
			return fmt.Errorf("%w: machine %q: invalid cpus %d", ErrInvalidConfig, name, m.CPUs)
		}
		if m.Memory < 128 {
			return fmt.Errorf("%w: machine %q: memory %d MiB is below 128 MiB minimum", ErrInvalidConfig, name, m.Memory)
		}
		switch m.DiskBus {
		case "auto", "virtio", "nvme", "scsi", "lsi", "sata", "ide":
		default:
			return fmt.Errorf("%w: machine %q: unsupported disk_bus %q", ErrInvalidConfig, name, m.DiskBus)
		}
		switch m.IOMode {
		case "auto", "direct", "cached":
		default:
			return fmt.Errorf("%w: machine %q: unsupported io_mode %q", ErrInvalidConfig, name, m.IOMode)
		}
		switch m.Firmware {
		case "auto", "bios", "uefi":
		default:
			return fmt.Errorf("%w: machine %q: unsupported firmware %q", ErrInvalidConfig, name, m.Firmware)
		}
		switch m.MachineType {
		case "auto", "q35", "pc", "virt":
		default:
			return fmt.Errorf("%w: machine %q: unsupported machine_type %q", ErrInvalidConfig, name, m.MachineType)
		}
		switch m.MgmtNICModel {
		case "auto", "virtio-net-pci", "e1000", "e1000e", "rtl8139", "vmxnet3":
		default:
			return fmt.Errorf("%w: machine %q: unsupported mgmt_nic_model %q", ErrInvalidConfig, name, m.MgmtNICModel)
		}
		switch m.SerialMode {
		case "auto", "file", "socket":
		default:
			return fmt.Errorf("%w: machine %q: unsupported serial_mode %q", ErrInvalidConfig, name, m.SerialMode)
		}

		if m.Autostart == nil || *m.Autostart {
			totalRAM += m.Memory
			totalCPUs += m.CPUs
		}

		seenDisks := make(map[string]bool, len(m.Disks))
		for _, d := range m.Disks {
			if !identRe.MatchString(d.Name) {
				return fmt.Errorf("%w: machine %q: invalid extra disk name %q", ErrInvalidConfig, name, d.Name)
			}
			if seenDisks[d.Name] {
				return fmt.Errorf("%w: machine %q: duplicate extra disk %q", ErrInvalidConfig, name, d.Name)
			}
			seenDisks[d.Name] = true
			if d.SizeGB <= 0 {
				return fmt.Errorf("%w: machine %q disk %q: size_gb must be positive", ErrInvalidConfig, name, d.Name)
			}
			switch d.Format {
			case "qcow2", "raw":
			default:
				return fmt.Errorf("%w: machine %q disk %q: unsupported format %q", ErrInvalidConfig, name, d.Name, d.Format)
			}
			switch d.Bus {
			case "virtio", "nvme", "scsi", "lsi", "sata", "ide":
			default:
				return fmt.Errorf("%w: machine %q disk %q: unsupported bus %q", ErrInvalidConfig, name, d.Name, d.Bus)
			}
		}

		for idx, nic := range m.NICs {
			if _, ok := c.Networks[nic.Network]; !ok {
				return fmt.Errorf("%w: machine %q nic[%d]: undeclared network %q", ErrInvalidConfig, name, idx, nic.Network)
			}
			hw, err := net.ParseMAC(nic.MAC)
			if err != nil || len(hw) != 6 {
				return fmt.Errorf("%w: machine %q nic[%d]: invalid MAC %q", ErrInvalidConfig, name, idx, nic.MAC)
			}
			if ipStr := strings.TrimSpace(nic.IP); ipStr != "" && ipStr != "dhcp" {
				if _, err := netip.ParsePrefix(ipStr); err != nil {
					return fmt.Errorf("%w: machine %q nic[%d]: IP %q must be CIDR (e.g. 10.240.101.2/24) or dhcp", ErrInvalidConfig, name, idx, ipStr)
				}
			}
			if nic.MTU < 576 || nic.MTU > 9216 {
				return fmt.Errorf("%w: machine %q nic[%d]: mtu %d outside 576..9216", ErrInvalidConfig, name, idx, nic.MTU)
			}
			switch nic.Model {
			case "auto", "virtio-net-pci", "e1000", "e1000e", "rtl8139", "vmxnet3":
			default:
				return fmt.Errorf("%w: machine %q nic[%d]: unsupported model %q", ErrInvalidConfig, name, idx, nic.Model)
			}
		}

		for idx, pf := range m.ForwardedPorts {
			if pf.Guest <= 0 || pf.Guest > 65535 || pf.Host <= 0 || pf.Host > 65535 {
				return fmt.Errorf("%w: machine %q forwarded_ports[%d]: invalid port %d->%d", ErrInvalidConfig, name, idx, pf.Host, pf.Guest)
			}
			switch pf.Protocol {
			case "tcp", "udp":
			default:
				return fmt.Errorf("%w: machine %q forwarded_ports[%d]: invalid protocol %q", ErrInvalidConfig, name, idx, pf.Protocol)
			}
		}

		for idx, p := range m.Provision {
			if err := c.validateProvision(name, idx, p, checkFiles); err != nil {
				return err
			}
		}
	}

	if primaryCount > 1 {
		return fmt.Errorf("%w: at most one machine may set primary: true (found %d)", ErrInvalidConfig, primaryCount)
	}
	if c.Limits.MaxMemoryMB > 0 && totalRAM > c.Limits.MaxMemoryMB {
		return fmt.Errorf("%w: autostart machines require %d MiB RAM, exceeding limits.max_memory_mb (%d MiB)",
			ErrInvalidConfig, totalRAM, c.Limits.MaxMemoryMB)
	}
	if c.Limits.MaxCPUs > 0 && totalCPUs > c.Limits.MaxCPUs {
		return fmt.Errorf("%w: autostart machines require %d vCPUs, exceeding limits.max_cpus (%d)",
			ErrInvalidConfig, totalCPUs, c.Limits.MaxCPUs)
	}
	return nil
}

// ResolveTargets resolves CLI [vm...] arguments across workspace machines:
//   - If singleTarget is true (e.g. `gorgon ssh`), empty args selects the single or primary machine.
//   - If singleTarget is false (e.g. `gorgon up`), empty args selects all autostart machines (or all machines if includeNonAutostart is true).
func (c *Config) ResolveTargets(args []string, singleTarget bool, includeNonAutostart bool) ([]string, error) {
	if len(args) > 0 {
		out := make([]string, 0, len(args))
		seen := make(map[string]bool, len(args))
		for _, a := range args {
			if _, ok := c.Machines[a]; !ok {
				return nil, fmt.Errorf("%w: machine %q not defined in manifest", ErrInvalidConfig, a)
			}
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
		return out, nil
	}

	if singleTarget {
		if len(c.MachineOrder) == 1 {
			return []string{c.MachineOrder[0]}, nil
		}
		for _, name := range c.MachineOrder {
			if c.Machines[name].Primary {
				return []string{name}, nil
			}
		}
		return nil, fmt.Errorf("%w: multi-machine environment requires a target machine name (%s)",
			ErrInvalidConfig, strings.Join(c.MachineOrder, ", "))
	}

	var out []string
	for _, name := range c.MachineOrder {
		m := c.Machines[name]
		if includeNonAutostart || m.Autostart == nil || *m.Autostart {
			out = append(out, name)
		}
	}
	return out, nil
}

// DeterministicMAC derives a locally-consistent QEMU unicast MAC (52:54:00:xx:yy:zz).
func DeterministicMAC(projectName, machineName string, nicIndex int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d", projectName, machineName, nicIndex)))
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", sum[0], sum[1], sum[2])
}

func (c *Config) validateProvision(machine string, idx int, p ProvisionSpec, checkFiles bool) error {
	switch p.Run {
	case "once", "always", "never":
	default:
		return fmt.Errorf("%w: machine %q provision[%d]: invalid run policy %q", ErrInvalidConfig, machine, idx, p.Run)
	}

	switch p.Type {
	case "shell":
		hasInline := strings.TrimSpace(p.Inline) != ""
		hasPath := strings.TrimSpace(p.Path) != ""
		if hasInline == hasPath {
			return fmt.Errorf("%w: machine %q provision[%d] (shell): specify exactly one of inline or path", ErrInvalidConfig, machine, idx)
		}
		if hasPath && checkFiles {
			scriptPath := p.Path
			if !filepath.IsAbs(scriptPath) {
				scriptPath = filepath.Join(c.ProjectDir, scriptPath)
			}
			if fi, err := os.Stat(scriptPath); err != nil || fi.IsDir() {
				return fmt.Errorf("%w: machine %q provision[%d]: script path %q not found", ErrInvalidConfig, machine, idx, p.Path)
			}
		}
	case "file":
		srcs := p.AllSources()
		if len(srcs) == 0 {
			return fmt.Errorf("%w: machine %q provision[%d] (file): source or sources is required", ErrInvalidConfig, machine, idx)
		}
		if strings.TrimSpace(p.Destination) == "" {
			return fmt.Errorf("%w: machine %q provision[%d] (file): destination is required", ErrInvalidConfig, machine, idx)
		}
		if checkFiles {
			for _, rel := range srcs {
				sp := rel
				if !filepath.IsAbs(sp) {
					sp = filepath.Join(c.ProjectDir, sp)
				}
				if _, err := os.Stat(sp); err != nil {
					return fmt.Errorf("%w: machine %q provision[%d]: file source %q not found", ErrInvalidConfig, machine, idx, rel)
				}
			}
		}
	default:
		return fmt.Errorf("%w: machine %q provision[%d]: unsupported type %q (expected shell or file)", ErrInvalidConfig, machine, idx, p.Type)
	}
	return nil
}

// AllSources returns the combined deduplicated list of file provisioner sources.
func (p ProvisionSpec) AllSources() []string {
	var out []string
	if strings.TrimSpace(p.Source) != "" {
		out = append(out, strings.TrimSpace(p.Source))
	}
	for _, s := range p.Sources {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func mergeSSH(base SSHConfig, over *SSHConfig) SSHConfig {
	res := base
	if over != nil {
		if strings.TrimSpace(over.Username) != "" {
			res.Username = strings.TrimSpace(over.Username)
			res.UsernameExplicit = true
		}
		if over.Port != 0 {
			res.Port = over.Port
		}
		if over.Wait != nil {
			v := *over.Wait
			res.Wait = &v
		}
		if over.InsertKey != nil {
			v := *over.InsertKey
			res.InsertKey = &v
		}
		if over.AuthorizeRoot != nil {
			v := *over.AuthorizeRoot
			res.AuthorizeRoot = &v
		}
		if over.ForwardAgent {
			res.ForwardAgent = true
		}
		if len(over.ExtraAuthorizedKeys) > 0 {
			res.ExtraAuthorizedKeys = append([]string(nil), over.ExtraAuthorizedKeys...)
		}
	}
	if strings.TrimSpace(res.Username) == "" {
		res.Username = DefaultSSHUser
	}
	if res.Port == 0 {
		res.Port = 22
	}
	if res.InsertKey == nil {
		t := true
		res.InsertKey = &t
	}
	if res.AuthorizeRoot == nil {
		t := true
		res.AuthorizeRoot = &t
	}
	return res
}

func normalizeProvision(p *ProvisionSpec, idx int) {
	p.Type = strings.ToLower(strings.TrimSpace(p.Type))
	if strings.TrimSpace(p.Name) == "" {
		p.Name = fmt.Sprintf("%s-%d", p.Type, idx+1)
	}
	if strings.TrimSpace(p.Run) == "" {
		p.Run = "once"
	}
	if p.Privileged == nil {
		defPriv := p.Type == "shell"
		p.Privileged = &defPriv
	}
}

func inferArch(boxName string, customBoxes map[string]BoxSpec) string {
	if b, ok := customBoxes[boxName]; ok && strings.TrimSpace(b.Arch) != "" {
		return strings.TrimSpace(b.Arch)
	}
	lower := strings.ToLower(boxName)
	if strings.Contains(lower, "arm64") || strings.Contains(lower, "aarch64") {
		return "arm64"
	}
	if strings.Contains(lower, "amd64") || strings.Contains(lower, "x86_64") || strings.Contains(lower, "64") {
		return "amd64"
	}
	if runtime.GOARCH == "arm64" {
		return "arm64"
	}
	return "amd64"
}

func sanitizeIdent(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-_.")
	if out == "" {
		return "gorgon-lab"
	}
	return out
}
