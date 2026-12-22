package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MachineStatus mirrors Vagrant's machine lifecycle states.
type MachineStatus string

const (
	StatusNotCreated MachineStatus = "not created"
	StatusRunning    MachineStatus = "running"
	StatusPoweroff   MachineStatus = "poweroff"
)

// Store manages both global ($GORGON_HOME) and per-project (.gorgon) state directories.
type Store struct {
	HomeDir    string
	BoxesDir   string
	KeysDir    string
	LocksDir   string
	IndexFile  string
	ProjectDir string
	DotfileDir string
}

// ForwardedPortState records a live host-to-guest forwarded port mapping.
type ForwardedPortState struct {
	Guest    int    `json:"guest"`
	Host     int    `json:"host"`
	HostIP   string `json:"host_ip"`
	Protocol string `json:"protocol"`
}

// SnapshotRecord tracks a saved VM snapshot (live QMP or offline qcow2).
type SnapshotRecord struct {
	Name      string    `json:"name"`
	LiveQMP   bool      `json:"live_qmp"`
	CreatedAt time.Time `json:"created_at"`
}

// MachineState persists runtime metadata for a single VM under .gorgon/machines/<name>/state.json.
type MachineState struct {
	ID             string               `json:"id"`
	Name           string               `json:"name"`
	ProjectName    string               `json:"project_name"`
	ProjectDir     string               `json:"project_dir"`
	DotfileDir     string               `json:"dotfile_dir"`
	Box            string               `json:"box"`
	Arch           string               `json:"arch"`
	OSFamily       string               `json:"os_family,omitempty"`
	Firmware       string               `json:"firmware"`
	DiskBus        string               `json:"disk_bus,omitempty"`
	MachineType    string               `json:"machine_type,omitempty"`
	MgmtNICModel   string               `json:"mgmt_nic_model,omitempty"`
	SerialMode     string               `json:"serial_mode,omitempty"`
	SerialSocket   string               `json:"serial_socket,omitempty"`
	Accel          string               `json:"accel"`
	PID            int                  `json:"pid"`
	QMPSocket      string               `json:"qmp_socket"`
	SerialLog      string               `json:"serial_log"`
	OverlayDisk    string               `json:"overlay_disk"`
	UEFIVarsFile   string               `json:"uefi_vars_file,omitempty"`
	SeedISO        string               `json:"seed_iso,omitempty"`
	ExtraDisks     map[string]string    `json:"extra_disks,omitempty"`
	SSHHost        string               `json:"ssh_host"`
	SSHPort        int                  `json:"ssh_port"`
	SSHUser        string               `json:"ssh_user"`
	SSHKeyPath     string               `json:"ssh_key_path"`
	ForwardedPorts []ForwardedPortState `json:"forwarded_ports,omitempty"`
	Provisioned    bool                 `json:"provisioned"`
	SnapshotStack  []string             `json:"snapshot_stack,omitempty"`
	Snapshots      []SnapshotRecord     `json:"snapshots,omitempty"`
	CreatedAt      time.Time            `json:"created_at"`
	UpdatedAt      time.Time            `json:"updated_at"`
}

// IndexEntry mirrors one row in `gorgon global-status` ($GORGON_HOME/machine-index.json).
type IndexEntry struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Provider    string        `json:"provider"`
	State       MachineStatus `json:"state"`
	ProjectName string        `json:"project_name"`
	ProjectDir  string        `json:"project_dir"`
	DotfileDir  string        `json:"dotfile_dir"`
	SSHPort     int           `json:"ssh_port,omitempty"`
	PID         int           `json:"pid,omitempty"`
	UpdatedAt   time.Time     `json:"updated_at"`
}

type machineIndexDoc struct {
	Version  int                   `json:"version"`
	Machines map[string]IndexEntry `json:"machines"`
}

// Open resolves $GORGON_HOME (default ~/.gorgon.d) and $GORGON_DOTFILE_PATH (default <projectDir>/.gorgon).
func Open(projectDir string) (*Store, error) {
	home := strings.TrimSpace(os.Getenv("GORGON_HOME"))
	if home == "" {
		userHome, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		home = filepath.Join(userHome, ".gorgon.d")
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return nil, err
	}

	var absProj string
	if strings.TrimSpace(projectDir) != "" {
		absProj, err = filepath.Abs(projectDir)
		if err != nil {
			return nil, err
		}
	}

	dot := strings.TrimSpace(os.Getenv("GORGON_DOTFILE_PATH"))
	if dot == "" {
		if absProj != "" {
			dot = filepath.Join(absProj, ".gorgon")
		}
	} else if !filepath.IsAbs(dot) && absProj != "" {
		dot = filepath.Join(absProj, dot)
	}
	if dot != "" {
		dot, err = filepath.Abs(dot)
		if err != nil {
			return nil, err
		}
	}

	s := &Store{
		HomeDir:    absHome,
		BoxesDir:   filepath.Join(absHome, "boxes"),
		KeysDir:    filepath.Join(absHome, "keys"),
		LocksDir:   filepath.Join(absHome, "locks"),
		IndexFile:  filepath.Join(absHome, "machine-index.json"),
		ProjectDir: absProj,
		DotfileDir: dot,
	}
	for _, d := range []string{s.HomeDir, s.BoxesDir, s.KeysDir, s.LocksDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// MachineID derives a deterministic 7-hex-character Vagrant-style machine ID from (dotfileDir, machineName).
func MachineID(dotfileDir, machineName string) string {
	sum := sha256.Sum256([]byte(dotfileDir + "::" + machineName))
	return hex.EncodeToString(sum[:])[:7]
}

// MachineDir returns .gorgon/machines/<name>.
func (s *Store) MachineDir(name string) string {
	return filepath.Join(s.DotfileDir, "machines", name)
}

// SwitchDir returns .gorgon/switch for userland L2 switch sockets and logs.
func (s *Store) SwitchDir() string {
	return filepath.Join(s.DotfileDir, "switch")
}

// SaveMachine atomically writes .gorgon/machines/<name>/state.json, manages the action_provision marker,
// and updates $GORGON_HOME/machine-index.json.
func (s *Store) SaveMachine(ms *MachineState) error {
	if ms == nil || strings.TrimSpace(ms.Name) == "" {
		return errors.New("state: nil or unnamed MachineState")
	}
	mdir := s.MachineDir(ms.Name)
	if err := os.MkdirAll(mdir, 0o755); err != nil {
		return err
	}
	if ms.ID == "" {
		ms.ID = MachineID(s.DotfileDir, ms.Name)
	}
	ms.DotfileDir = s.DotfileDir
	if ms.ProjectDir == "" {
		ms.ProjectDir = s.ProjectDir
	}
	now := time.Now().UTC()
	if ms.CreatedAt.IsZero() {
		ms.CreatedAt = now
	}
	ms.UpdatedAt = now

	raw, err := json.MarshalIndent(ms, "", "  ")
	if err != nil {
		return err
	}
	statePath := filepath.Join(mdir, "state.json")
	if err := writeFileAtomic(statePath, append(raw, '\n'), 0o644); err != nil {
		return err
	}

	sentinel := filepath.Join(mdir, "action_provision")
	if ms.Provisioned {
		_ = writeFileAtomic(sentinel, []byte("1\n"), 0o644)
	} else {
		_ = os.Remove(sentinel)
	}

	return s.UpsertIndex(IndexEntry{
		ID:          ms.ID,
		Name:        ms.Name,
		Provider:    "qemu",
		State:       InspectMachineStatus(ms),
		ProjectName: ms.ProjectName,
		ProjectDir:  ms.ProjectDir,
		DotfileDir:  s.DotfileDir,
		SSHPort:     ms.SSHPort,
		PID:         ms.PID,
		UpdatedAt:   ms.UpdatedAt,
	})
}

// LoadMachine reads .gorgon/machines/<name>/state.json (returning nil, nil if not created).
func (s *Store) LoadMachine(name string) (*MachineState, error) {
	statePath := filepath.Join(s.MachineDir(name), "state.json")
	raw, err := os.ReadFile(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var ms MachineState
	if err := json.Unmarshal(raw, &ms); err != nil {
		return nil, err
	}
	sentinel := filepath.Join(s.MachineDir(name), "action_provision")
	if _, err := os.Stat(sentinel); err == nil {
		ms.Provisioned = true
	}
	return &ms, nil
}

// RemoveMachine deletes .gorgon/machines/<name> and removes its entry from machine-index.json.
func (s *Store) RemoveMachine(name string) error {
	id := MachineID(s.DotfileDir, name)
	if ms, _ := s.LoadMachine(name); ms != nil && ms.ID != "" {
		id = ms.ID
	}
	if err := os.RemoveAll(s.MachineDir(name)); err != nil {
		return err
	}
	return s.RemoveIndex(id)
}

// InspectMachineStatus checks overlay existence and PID liveness to report running/poweroff/not created.
func InspectMachineStatus(ms *MachineState) MachineStatus {
	if ms == nil || strings.TrimSpace(ms.OverlayDisk) == "" {
		return StatusNotCreated
	}
	if _, err := os.Stat(ms.OverlayDisk); err != nil {
		return StatusNotCreated
	}
	if ms.PID > 0 && isProcessAlive(ms.PID) {
		return StatusRunning
	}
	return StatusPoweroff
}

// UpsertIndex updates one machine record inside $GORGON_HOME/machine-index.json under an advisory flock.
func (s *Store) UpsertIndex(entry IndexEntry) error {
	lockPath := filepath.Join(s.LocksDir, "machine-index.lock")
	return withFileLock(lockPath, func() error {
		doc, err := s.readIndexUnlocked()
		if err != nil {
			return err
		}
		if entry.Provider == "" {
			entry.Provider = "qemu"
		}
		if entry.UpdatedAt.IsZero() {
			entry.UpdatedAt = time.Now().UTC()
		}
		doc.Machines[entry.ID] = entry
		return s.writeIndexUnlocked(doc)
	})
}

// RemoveIndex deletes one machine ID from $GORGON_HOME/machine-index.json under an advisory flock.
func (s *Store) RemoveIndex(id string) error {
	lockPath := filepath.Join(s.LocksDir, "machine-index.lock")
	return withFileLock(lockPath, func() error {
		doc, err := s.readIndexUnlocked()
		if err != nil {
			return err
		}
		delete(doc.Machines, id)
		return s.writeIndexUnlocked(doc)
	})
}

// ListGlobalIndex returns all tracked machines across projects, refreshing live status and optionally pruning dead entries.
func (s *Store) ListGlobalIndex(prune bool) ([]IndexEntry, error) {
	lockPath := filepath.Join(s.LocksDir, "machine-index.lock")
	var entries []IndexEntry
	err := withFileLock(lockPath, func() error {
		doc, err := s.readIndexUnlocked()
		if err != nil {
			return err
		}
		dirty := false
		for id, e := range doc.Machines {
			stateFile := filepath.Join(e.DotfileDir, "machines", e.Name, "state.json")
			raw, err := os.ReadFile(stateFile)
			if err != nil {
				if prune {
					delete(doc.Machines, id)
					dirty = true
					continue
				}
				e.State = StatusNotCreated
			} else {
				var ms MachineState
				if json.Unmarshal(raw, &ms) == nil {
					live := InspectMachineStatus(&ms)
					if live == StatusNotCreated && prune {
						delete(doc.Machines, id)
						dirty = true
						continue
					}
					if e.State != live {
						e.State = live
						doc.Machines[id] = e
						dirty = true
					}
				}
			}
			entries = append(entries, e)
		}
		if dirty {
			if err := s.writeIndexUnlocked(doc); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ProjectDir != entries[j].ProjectDir {
			return entries[i].ProjectDir < entries[j].ProjectDir
		}
		return entries[i].Name < entries[j].Name
	})
	return entries, nil
}

// AllocateLoopbackPort selects a free 127.0.0.1 TCP port (defaulting to Vagrant's 2222..2999 range)
// while avoiding ports already assigned to running machines in machine-index.json.
func (s *Store) AllocateLoopbackPort(preferred int, rangeStart int) (int, error) {
	if rangeStart <= 0 {
		rangeStart = 2222
	}
	lockPath := filepath.Join(s.LocksDir, "ports.lock")
	var chosen int
	err := withFileLock(lockPath, func() error {
		doc, err := s.readIndexUnlocked()
		if err != nil {
			return err
		}
		claimed := make(map[int]bool, len(doc.Machines))
		for _, e := range doc.Machines {
			if e.SSHPort > 0 && e.PID > 0 && isProcessAlive(e.PID) {
				claimed[e.SSHPort] = true
			}
		}

		if preferred > 0 && !claimed[preferred] && canBindLoopbackTCP(preferred) {
			chosen = preferred
			return nil
		}
		for port := rangeStart; port < rangeStart+1000; port++ {
			if claimed[port] {
				continue
			}
			if canBindLoopbackTCP(port) {
				chosen = port
				return nil
			}
		}
		return fmt.Errorf("state: no available loopback port in range %d..%d", rangeStart, rangeStart+999)
	})
	return chosen, err
}

func canBindLoopbackTCP(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func (s *Store) readIndexUnlocked() (*machineIndexDoc, error) {
	raw, err := os.ReadFile(s.IndexFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &machineIndexDoc{Version: 1, Machines: make(map[string]IndexEntry)}, nil
		}
		return nil, err
	}
	var doc machineIndexDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Version == 0 {
		doc.Version = 1
	}
	if doc.Machines == nil {
		doc.Machines = make(map[string]IndexEntry)
	}
	return &doc, nil
}

func (s *Store) writeIndexUnlocked(doc *machineIndexDoc) error {
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.IndexFile, append(raw, '\n'), 0o644)
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	tmp := fmt.Sprintf("%s.tmp-%d", dst, os.Getpid())
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
