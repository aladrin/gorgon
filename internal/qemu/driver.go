package qemu

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aladrin/gorgon/internal/box"
	"github.com/aladrin/gorgon/internal/config"
	"github.com/aladrin/gorgon/internal/iso9660"
	"github.com/aladrin/gorgon/internal/l2switch"
	"github.com/aladrin/gorgon/internal/provision"
	"github.com/aladrin/gorgon/internal/qmp"
	"github.com/aladrin/gorgon/internal/state"
)

// Driver coordinates box caching, userland L2 switch supervision, QEMU VM processes, snapshots, and provisioning.
type Driver struct {
	Cfg      *config.Config
	Store    *state.Store
	Boxes    *box.Manager
	Host     HostReport
	SelfBin  string
	QEMUImg  string
	SSHBin   string
	RsyncBin string
	BootWait time.Duration
	Stdout   io.Writer
	Stderr   io.Writer
	Logf     func(format string, args ...any)
}

// UpOptions controls `gorgon up` provisioning behavior.
type UpOptions struct {
	RunProvision   bool
	ForceProvision bool
	ProvisionWith  []string
}

// MachineStats bundles QMP block-device telemetry and machine status for `gorgon stats`.
type MachineStats struct {
	Name       string                 `json:"name"`
	Status     state.MachineStatus    `json:"status"`
	PID        int                    `json:"pid,omitempty"`
	SSHPort    int                    `json:"ssh_port,omitempty"`
	Accel      string                 `json:"accel,omitempty"`
	BlockStats []qmp.DeviceBlockStats `json:"block_stats,omitempty"`
}

// LabStats aggregates per-machine QMP block counters and userland L2 switch counters.
type LabStats struct {
	Project  string                 `json:"project"`
	Machines []MachineStats         `json:"machines"`
	Networks []l2switch.FabricStats `json:"networks,omitempty"`
}

// NewDriver constructs a QEMU lifecycle Driver for cfg and store.
func NewDriver(cfg *config.Config, store *state.Store, logf func(string, ...any)) (*Driver, error) {
	if logf == nil {
		logf = func(format string, args ...any) {
			fmt.Fprintf(os.Stdout, format+"\n", args...)
		}
	}
	selfBin, err := os.Executable()
	if err != nil {
		selfBin = os.Args[0]
	}
	qemuImg := os.Getenv("GORGON_QEMU_IMG")
	if qemuImg == "" {
		qemuImg = "qemu-img"
	}
	sshBin := os.Getenv("GORGON_SSH_BIN")
	if sshBin == "" {
		sshBin = "ssh"
	}
	rsyncBin := os.Getenv("GORGON_RSYNC_BIN")
	if rsyncBin == "" {
		rsyncBin = "rsync"
	}
	return &Driver{
		Cfg:      cfg,
		Store:    store,
		Boxes:    box.NewManager(store.BoxesDir, store.KeysDir, logf),
		Host:     InspectHost(),
		SelfBin:  selfBin,
		QEMUImg:  qemuImg,
		SSHBin:   sshBin,
		RsyncBin: rsyncBin,
		BootWait: func() time.Duration {
			if raw := strings.TrimSpace(os.Getenv("GORGON_BOOT_TIMEOUT")); raw != "" {
				if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
					return parsed
				}
			}
			return 5 * time.Minute
		}(),
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Logf:   logf,
	}, nil
}

// SwitchSocketPath returns the UNIX domain control socket path for this project's L2 switch daemon.
func (d *Driver) SwitchSocketPath() string {
	return filepath.Join(d.Store.SwitchDir(), "control.sock")
}

// SwitchPIDPath returns the PID file path for this project's L2 switch daemon.
func (d *Driver) SwitchPIDPath() string {
	return filepath.Join(d.Store.SwitchDir(), "switchd.pid")
}

// EnsureSwitchDaemon ensures the per-project `_switchd` process is running and pre-creates declared L2 networks.
func (d *Driver) EnsureSwitchDaemon(ctx context.Context) (*l2switch.ControlClient, error) {
	needL2 := false
	for _, nw := range d.Cfg.Networks {
		if nw.Mode == "l2" {
			needL2 = true
			break
		}
	}
	if !needL2 {
		return nil, nil
	}

	if err := os.MkdirAll(d.Store.SwitchDir(), 0o755); err != nil {
		return nil, err
	}
	sockPath := d.SwitchSocketPath()
	cli := l2switch.NewControlClient(sockPath)

	pingCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	_, pingErr := cli.Ping(pingCtx)
	cancel()

	if pingErr != nil {
		logFile, err := os.OpenFile(filepath.Join(d.Store.SwitchDir(), "switchd.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return nil, err
		}
		cmd := exec.Command(d.SelfBin, "_switchd", "--socket", sockPath, "--pidfile", d.SwitchPIDPath())
		configureDetachedProcess(cmd)
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Start(); err != nil {
			_ = logFile.Close()
			return nil, fmt.Errorf("qemu: start _switchd: %w", err)
		}
		_ = cmd.Process.Release()
		_ = logFile.Close()

		deadline := time.Now().Add(5 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			pCtx, pCancel := context.WithTimeout(ctx, 300*time.Millisecond)
			_, err := cli.Ping(pCtx)
			pCancel()
			if err == nil {
				ready = true
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if !ready {
			return nil, errors.New("qemu: timed out waiting for _switchd control socket")
		}
	}

	for netName, nw := range d.Cfg.Networks {
		if nw.Mode != "l2" {
			continue
		}
		if _, err := cli.EnsureNetwork(ctx, netName, nw.MTU); err != nil {
			return nil, err
		}
	}
	return cli, nil
}

// StopSwitchIfIdle shuts down `_switchd` when no machines in this project remain running.
func (d *Driver) StopSwitchIfIdle(ctx context.Context, force bool) {
	if !force {
		for _, name := range d.Cfg.MachineOrder {
			ms, err := d.Store.LoadMachine(name)
			if err == nil && state.InspectMachineStatus(ms) == state.StatusRunning {
				return
			}
		}
	}
	sockPath := d.SwitchSocketPath()
	if _, err := os.Stat(sockPath); err == nil {
		sCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_ = l2switch.NewControlClient(sockPath).Shutdown(sCtx)
		cancel()
	}
	if raw, err := os.ReadFile(d.SwitchPIDPath()); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
			_ = terminatePID(pid, true)
		}
		_ = os.Remove(d.SwitchPIDPath())
	}
}

// Up boots and optionally provisions the selected machines across the workspace.
func (d *Driver) Up(ctx context.Context, names []string, opts UpOptions) error {
	if err := d.checkHostBudget(names); err != nil {
		return err
	}
	swCli, err := d.EnsureSwitchDaemon(ctx)
	if err != nil {
		return err
	}

	privKeyPath, pubKey, err := d.Boxes.EnsureLabKeyPair()
	if err != nil {
		return err
	}

	for _, name := range names {
		spec := d.Cfg.Machines[name]
		existing, err := d.Store.LoadMachine(name)
		if err != nil {
			return err
		}
		curStatus := state.InspectMachineStatus(existing)
		firstCreate := curStatus == state.StatusNotCreated

		if curStatus == state.StatusRunning {
			d.Logf("==> %s: Virtual machine is already running.", name)
			if opts.ForceProvision || len(opts.ProvisionWith) > 0 {
				if err := d.runMachineProvision(ctx, name, spec, existing, opts); err != nil {
					return err
				}
			}
			continue
		}

		boxMeta, err := d.Boxes.Ensure(ctx, spec.Box, spec.Arch, d.Cfg.Boxes)
		if err != nil {
			return err
		}

		_, defaultMach, _, _ := ResolveAccelAndCPU(spec.Arch, spec.CPUModel, d.Host)
		_, _, _, _, sshWait := ResolveMachineHardware(spec, boxMeta, defaultMach)

		ms, err := d.prepareMachineArtifacts(ctx, name, spec, boxMeta, existing, privKeyPath, pubKey)
		if err != nil {
			return err
		}

		if err := d.launchQEMUProcess(ctx, name, spec, boxMeta, ms, swCli); err != nil {
			return err
		}

		if !sshWait {
			serialDesc := ms.SerialLog
			if ms.SerialSocket != "" {
				serialDesc = ms.SerialSocket
			}
			d.Logf("==> %s: Machine booted (ssh.wait=false, serial=%s, %s)", name, serialDesc, ms.Accel)
			if !ms.Provisioned && len(spec.Provision) == 0 {
				ms.Provisioned = true
				if err := d.Store.SaveMachine(ms); err != nil {
					return err
				}
			}
			continue
		}

		d.Logf("==> %s: Waiting for machine to boot. This may take a few minutes...", name)
		target := d.TargetFor(ms, spec)
		waitCtx, cancel := context.WithTimeout(ctx, d.BootWait)
		err = provision.WaitForSSH(waitCtx, target)
		cancel()
		if err != nil {
			return err
		}
		d.Logf("==> %s: Machine booted and ready! (127.0.0.1:%d -> :22, %s)", name, ms.SSHPort, ms.Accel)

		if NeedsPostBootGuestNet(boxMeta.OSFamily, boxMeta.VagrantBox, boxMeta.Name, boxMeta.InitSystem, spec) {
			if err := d.configureGuestNetwork(ctx, target, boxMeta.OSFamily, spec); err != nil {
				return err
			}
		}

		if err := provision.SyncRsyncFolders(ctx, target, d.Cfg.ProjectDir, spec.SyncedFolders, d.Logf); err != nil {
			return err
		}

		if opts.RunProvision {
			runOpts := opts
			if firstCreate {
				runOpts.ForceProvision = true
			}
			if err := d.runMachineProvision(ctx, name, spec, ms, runOpts); err != nil {
				return err
			}
		}
	}

	return d.writeProjectSSHConfig()
}

// Provision runs configured provisioners against already-running target machines.
func (d *Driver) Provision(ctx context.Context, names []string, provisionWith []string) error {
	for _, name := range names {
		spec := d.Cfg.Machines[name]
		ms, err := d.Store.LoadMachine(name)
		if err != nil {
			return err
		}
		if state.InspectMachineStatus(ms) != state.StatusRunning {
			return fmt.Errorf("qemu: machine %q is not running (run 'gorgon up %s' first)", name, name)
		}
		target := d.TargetFor(ms, spec)
		if err := provision.SyncRsyncFolders(ctx, target, d.Cfg.ProjectDir, spec.SyncedFolders, d.Logf); err != nil {
			return err
		}
		if err := d.runMachineProvision(ctx, name, spec, ms, UpOptions{
			RunProvision:   true,
			ForceProvision: true,
			ProvisionWith:  provisionWith,
		}); err != nil {
			return err
		}
	}
	return nil
}

// Halt shuts down running machines gracefully via QMP `system_powerdown` (or immediately when force is true).
func (d *Driver) Halt(ctx context.Context, names []string, force bool) error {
	for _, name := range names {
		ms, err := d.Store.LoadMachine(name)
		if err != nil || ms == nil {
			continue
		}
		if state.InspectMachineStatus(ms) != state.StatusRunning {
			d.Logf("==> %s: Machine is not running.", name)
			ms.PID = 0
			_ = d.Store.SaveMachine(ms)
			continue
		}

		if !force {
			d.Logf("==> %s: Attempting graceful ACPI shutdown of VM...", name)
			qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			if qc, err := qmp.Dial(qCtx, ms.QMPSocket); err == nil {
				_ = qc.SystemPowerdown(qCtx)
				_ = qc.Close()
			}
			cancel()

			waitDeadline := time.Now().Add(20 * time.Second)
			for time.Now().Before(waitDeadline) {
				if !isPIDAlive(ms.PID) {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
		}

		if isPIDAlive(ms.PID) {
			d.Logf("==> %s: Forcing shutdown of VM...", name)
			qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			if qc, err := qmp.Dial(qCtx, ms.QMPSocket); err == nil {
				_ = qc.Quit(qCtx)
				_ = qc.Close()
			}
			cancel()

			time.Sleep(150 * time.Millisecond)
			if isPIDAlive(ms.PID) {
				_ = terminatePID(ms.PID, true)
			}
		}

		_ = os.Remove(ms.QMPSocket)
		if ms.SerialSocket != "" {
			_ = os.Remove(ms.SerialSocket)
		}
		ms.PID = 0
		if err := d.Store.SaveMachine(ms); err != nil {
			return err
		}
	}
	d.StopSwitchIfIdle(ctx, false)
	return d.writeProjectSSHConfig()
}

// Reload halts and restarts target machines with current gorgon.yaml settings while keeping CoW disks intact.
func (d *Driver) Reload(ctx context.Context, names []string, opts UpOptions) error {
	if err := d.Halt(ctx, names, false); err != nil {
		return err
	}
	return d.Up(ctx, names, opts)
}

// Destroy terminates target machines and deletes their CoW overlays, scratch disks, sockets, and state.
func (d *Driver) Destroy(ctx context.Context, names []string) error {
	if err := d.Halt(ctx, names, true); err != nil {
		return err
	}
	for _, name := range names {
		d.Logf("==> %s: Destroying VM and associated drives...", name)
		if err := d.Store.RemoveMachine(name); err != nil {
			return err
		}
	}
	d.StopSwitchIfIdle(ctx, false)
	_ = d.writeProjectSSHConfig()
	return nil
}

// SnapshotSave captures a named snapshot (live QMP `savevm` on SeaBIOS guests; offline `qemu-img snapshot` on UEFI).
func (d *Driver) SnapshotSave(ctx context.Context, name, snapName string) error {
	ms, err := d.Store.LoadMachine(name)
	if err != nil || ms == nil || state.InspectMachineStatus(ms) == state.StatusNotCreated {
		return fmt.Errorf("qemu: machine %q is not created", name)
	}
	st := state.InspectMachineStatus(ms)
	liveQMP := false

	if st == state.StatusRunning && ms.Firmware != "uefi" {
		d.Logf("==> %s: Saving live QMP snapshot '%s'...", name, snapName)
		qc, err := qmp.Dial(ctx, ms.QMPSocket)
		if err != nil {
			return err
		}
		err = qc.SaveVM(ctx, snapName)
		_ = qc.Close()
		if err != nil {
			return err
		}
		liveQMP = true
	} else {
		wasRunning := st == state.StatusRunning
		if wasRunning {
			if err := d.Halt(ctx, []string{name}, false); err != nil {
				return err
			}
		}
		d.Logf("==> %s: Saving disk snapshot '%s'...", name, snapName)
		if out, err := exec.CommandContext(ctx, d.QEMUImg, "snapshot", "-c", snapName, ms.OverlayDisk).CombinedOutput(); err != nil {
			return fmt.Errorf("qemu-img snapshot -c: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if ms.UEFIVarsFile != "" && fileExists(ms.UEFIVarsFile) {
			_ = copyFile(ms.UEFIVarsFile, ms.UEFIVarsFile+".snap."+snapName)
		}
		if wasRunning {
			if err := d.Up(ctx, []string{name}, UpOptions{RunProvision: false}); err != nil {
				return err
			}
			ms, _ = d.Store.LoadMachine(name)
		}
	}

	ms.Snapshots = upsertSnapshotRecord(ms.Snapshots, state.SnapshotRecord{
		Name:      snapName,
		LiveQMP:   liveQMP,
		CreatedAt: time.Now().UTC(),
	})
	return d.Store.SaveMachine(ms)
}

// SnapshotRestore reverts a machine to snapName (`loadvm` in under 300ms when live QMP; disk snapshot revert otherwise).
func (d *Driver) SnapshotRestore(ctx context.Context, name, snapName string) error {
	ms, err := d.Store.LoadMachine(name)
	if err != nil || ms == nil || state.InspectMachineStatus(ms) == state.StatusNotCreated {
		return fmt.Errorf("qemu: machine %q is not created", name)
	}

	rec, found := findSnapshotRecord(ms.Snapshots, snapName)
	st := state.InspectMachineStatus(ms)

	if (!found || rec.LiveQMP) && st == state.StatusRunning && ms.Firmware != "uefi" {
		d.Logf("==> %s: Restoring live QMP snapshot '%s'...", name, snapName)
		qc, err := qmp.Dial(ctx, ms.QMPSocket)
		if err == nil {
			loadErr := qc.LoadVM(ctx, snapName)
			_ = qc.Close()
			if loadErr == nil {
				return nil
			}
			if found && rec.LiveQMP {
				return loadErr
			}
		}
	}

	// Offline qcow2 snapshot restore path (UEFI guests or powered-off VMs).
	if st == state.StatusRunning {
		if err := d.Halt(ctx, []string{name}, true); err != nil {
			return err
		}
	}
	d.Logf("==> %s: Restoring disk snapshot '%s'...", name, snapName)
	if out, err := exec.CommandContext(ctx, d.QEMUImg, "snapshot", "-a", snapName, ms.OverlayDisk).CombinedOutput(); err != nil {
		return fmt.Errorf("qemu-img snapshot -a %s: %w (%s)", snapName, err, strings.TrimSpace(string(out)))
	}
	if ms.UEFIVarsFile != "" && fileExists(ms.UEFIVarsFile+".snap."+snapName) {
		_ = copyFile(ms.UEFIVarsFile+".snap."+snapName, ms.UEFIVarsFile)
	}
	return d.Up(ctx, []string{name}, UpOptions{RunProvision: false})
}

// SnapshotDelete deletes snapName from a machine's live QMP or qcow2 snapshot table.
func (d *Driver) SnapshotDelete(ctx context.Context, name, snapName string) error {
	ms, err := d.Store.LoadMachine(name)
	if err != nil || ms == nil || state.InspectMachineStatus(ms) == state.StatusNotCreated {
		return fmt.Errorf("qemu: machine %q is not created", name)
	}
	if state.InspectMachineStatus(ms) == state.StatusRunning {
		if qc, err := qmp.Dial(ctx, ms.QMPSocket); err == nil {
			_ = qc.DeleteVM(ctx, snapName)
			_ = qc.Close()
		}
	} else {
		_ = exec.CommandContext(ctx, d.QEMUImg, "snapshot", "-d", snapName, ms.OverlayDisk).Run()
	}
	if ms.UEFIVarsFile != "" {
		_ = os.Remove(ms.UEFIVarsFile + ".snap." + snapName)
	}
	filtered := ms.Snapshots[:0]
	for _, r := range ms.Snapshots {
		if r.Name != snapName {
			filtered = append(filtered, r)
		}
	}
	ms.Snapshots = filtered
	return d.Store.SaveMachine(ms)
}

// SnapshotPush pushes a timestamped snapshot onto the machine's snapshot stack.
func (d *Driver) SnapshotPush(ctx context.Context, names []string) error {
	tag := fmt.Sprintf("push_%d", time.Now().UnixNano())
	for _, name := range names {
		if err := d.SnapshotSave(ctx, name, tag); err != nil {
			return err
		}
		ms, err := d.Store.LoadMachine(name)
		if err != nil {
			return err
		}
		ms.SnapshotStack = append(ms.SnapshotStack, tag)
		if err := d.Store.SaveMachine(ms); err != nil {
			return err
		}
	}
	return nil
}

// SnapshotPop restores and deletes the most recently pushed snapshot on each target machine.
func (d *Driver) SnapshotPop(ctx context.Context, names []string) error {
	for _, name := range names {
		ms, err := d.Store.LoadMachine(name)
		if err != nil || ms == nil || len(ms.SnapshotStack) == 0 {
			return fmt.Errorf("qemu: machine %q has no pushed snapshots to pop", name)
		}
		top := ms.SnapshotStack[len(ms.SnapshotStack)-1]
		ms.SnapshotStack = ms.SnapshotStack[:len(ms.SnapshotStack)-1]
		if err := d.Store.SaveMachine(ms); err != nil {
			return err
		}
		if err := d.SnapshotRestore(ctx, name, top); err != nil {
			return err
		}
		_ = d.SnapshotDelete(ctx, name, top)
	}
	return nil
}

// CollectStats gathers QMP `query-blockstats` across machines and protocol/byte counters from `_switchd`.
func (d *Driver) CollectStats(ctx context.Context, names []string, resetSwitch bool) (LabStats, error) {
	out := LabStats{
		Project:  d.Cfg.Name,
		Machines: make([]MachineStats, 0, len(names)),
	}
	for _, name := range names {
		ms, err := d.Store.LoadMachine(name)
		if err != nil {
			return out, err
		}
		st := state.InspectMachineStatus(ms)
		mStat := MachineStats{
			Name:   name,
			Status: st,
		}
		if ms != nil {
			mStat.PID = ms.PID
			mStat.SSHPort = ms.SSHPort
			mStat.Accel = ms.Accel
		}
		if st == state.StatusRunning && ms != nil {
			qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			if qc, err := qmp.Dial(qCtx, ms.QMPSocket); err == nil {
				if bs, bErr := qc.QueryBlockStats(qCtx); bErr == nil {
					mStat.BlockStats = bs
				}
				_ = qc.Close()
			}
			cancel()
		}
		out.Machines = append(out.Machines, mStat)
	}

	sockPath := d.SwitchSocketPath()
	if _, err := os.Stat(sockPath); err == nil {
		sCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if fabs, err := l2switch.NewControlClient(sockPath).Stats(sCtx, "", resetSwitch); err == nil {
			out.Networks = fabs
		}
		cancel()
	}
	return out, nil
}

// TargetFor builds a provision.Target for an active MachineState, wiring bootstrap key fallback (for imported Vagrant boxes) when insert_key is enabled.
func (d *Driver) TargetFor(ms *state.MachineState, spec config.MachineSpec) provision.Target {
	forwardAgent := spec.SSH != nil && spec.SSH.ForwardAgent
	insertKey := spec.SSH == nil || spec.SSH.InsertKey == nil || *spec.SSH.InsertKey
	authRoot := spec.SSH == nil || spec.SSH.AuthorizeRoot == nil || *spec.SSH.AuthorizeRoot

	var desiredPub string
	var bootstrapKeys []string
	if insertKey && strings.TrimSpace(ms.SSHKeyPath) != "" {
		if rawPub, err := os.ReadFile(ms.SSHKeyPath + ".pub"); err == nil {
			desiredPub = strings.TrimSpace(string(rawPub))
		}
		bootstrapKeys = d.Boxes.BootstrapKeyPaths()
	}

	return provision.Target{
		MachineName:   ms.Name,
		Host:          ms.SSHHost,
		Port:          ms.SSHPort,
		User:          ms.SSHUser,
		KeyPath:       ms.SSHKeyPath,
		BootstrapKeys: bootstrapKeys,
		DesiredPubKey: desiredPub,
		AuthorizeRoot: authRoot,
		ForwardAgent:  forwardAgent,
		SSHBin:        d.SSHBin,
		RsyncBin:      d.RsyncBin,
	}
}

// ResolveSSHUser determines the default SSH login user for a machine, honoring explicit gorgon.yaml
// overrides first, then box-level metadata (such as migrated .box images), then legacy Vagrant box defaults.
func ResolveSSHUser(spec config.MachineSpec, boxMeta *box.Metadata) string {
	explicit := false
	user := config.DefaultSSHUser
	if spec.SSH != nil {
		if u := strings.TrimSpace(spec.SSH.Username); u != "" {
			user = u
			explicit = spec.SSH.UsernameExplicit || u != config.DefaultSSHUser
		}
	}
	if explicit {
		return user
	}
	if boxMeta != nil {
		if bu := strings.TrimSpace(boxMeta.SSHUser); bu != "" {
			return bu
		}
		if boxMeta.VagrantBox {
			return "vagrant"
		}
	}
	return user
}

func (d *Driver) prepareMachineArtifacts(
	ctx context.Context,
	name string,
	spec config.MachineSpec,
	boxMeta *box.Metadata,
	existing *state.MachineState,
	privKeyPath string,
	pubKey string,
) (*state.MachineState, error) {
	mdir := d.Store.MachineDir(name)
	if err := os.MkdirAll(mdir, 0o755); err != nil {
		return nil, err
	}

	_, defaultMach, _, _ := ResolveAccelAndCPU(spec.Arch, spec.CPUModel, d.Host)
	diskBus, machineType, mgmtNICModel, serialMode, _ := ResolveMachineHardware(spec, boxMeta, defaultMach)

	overlayPath := filepath.Join(mdir, "disk.qcow2")
	if !fileExists(overlayPath) {
		d.Logf("==> %s: Cloning '%s' (%s) thin CoW overlay...", name, boxMeta.Name, boxMeta.Arch)
		args := []string{"create", "-f", "qcow2", "-F", "qcow2", "-b", boxMeta.DiskPath, overlayPath}
		if spec.DiskGB > 0 {
			args = append(args, fmt.Sprintf("%dG", spec.DiskGB))
		}
		if out, err := exec.CommandContext(ctx, d.QEMUImg, args...).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("qemu: create CoW overlay: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}

	fwMode := spec.Firmware
	if fwMode == "" || fwMode == "auto" {
		fwMode = boxMeta.Firmware
	}
	if spec.Arch == "arm64" {
		fwMode = "uefi"
	}

	var uefiVars string
	if fwMode == "uefi" {
		fwPair, ok := d.Host.UEFIFirmware[spec.Arch]
		if !ok {
			return nil, fmt.Errorf("qemu: UEFI firmware not found for arch %q on host", spec.Arch)
		}
		if fwPair.VarsPath != "" {
			uefiVars = filepath.Join(mdir, "efivars.fd")
			if !fileExists(uefiVars) {
				if err := copyFile(fwPair.VarsPath, uefiVars); err != nil {
					return nil, fmt.Errorf("qemu: copy UEFI VARS template: %w", err)
				}
			}
		}
	}

	extraDisks := make(map[string]string, len(spec.Disks))
	for _, dk := range spec.Disks {
		dp := filepath.Join(mdir, fmt.Sprintf("extra-%s.%s", dk.Name, dk.Format))
		if !fileExists(dp) {
			if out, err := exec.CommandContext(ctx, d.QEMUImg, "create", "-f", dk.Format, dp, fmt.Sprintf("%dG", dk.SizeGB)).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("qemu: create extra disk %s: %w (%s)", dk.Name, err, strings.TrimSpace(string(out)))
			}
		}
		extraDisks[dk.Name] = dp
	}

	var seedISO string
	if NeedsSeedISO(boxMeta.OSFamily, boxMeta.VagrantBox) {
		seedISO = filepath.Join(mdir, "cidata.iso")
		mgmtMAC := config.DeterministicMAC(d.Cfg.Name, name, 99)
		seed := BuildNoCloudSeed(boxMeta.OSFamily, name, spec, mgmtMAC, pubKey)
		if err := iso9660.WriteNoCloud(seedISO, seed); err != nil {
			return nil, fmt.Errorf("qemu: write NoCloud cidata.iso: %w", err)
		}
	}

	var serialSocket string
	if serialMode == "socket" {
		serialSocket = filepath.Join(mdir, "serial.sock")
	}

	preferredPort := 0
	wasProvisioned := false
	var snaps []state.SnapshotRecord
	var snapStack []string
	var createdAt time.Time

	if existing != nil {
		preferredPort = existing.SSHPort
		wasProvisioned = existing.Provisioned
		snaps = existing.Snapshots
		snapStack = existing.SnapshotStack
		createdAt = existing.CreatedAt
	}

	sshPort, err := d.Store.AllocateLoopbackPort(preferredPort, 2222)
	if err != nil {
		return nil, err
	}

	sshUser := ResolveSSHUser(spec, boxMeta)

	fwdStates := make([]state.ForwardedPortState, 0, 1+len(spec.ForwardedPorts))
	fwdStates = append(fwdStates, state.ForwardedPortState{
		Guest:    22,
		Host:     sshPort,
		HostIP:   "127.0.0.1",
		Protocol: "tcp",
	})
	for _, pf := range spec.ForwardedPorts {
		hostPort := pf.Host
		if pf.AutoCorrect {
			if allocated, err := d.Store.AllocateLoopbackPort(pf.Host, pf.Host); err == nil {
				hostPort = allocated
			}
		}
		fwdStates = append(fwdStates, state.ForwardedPortState{
			Guest:    pf.Guest,
			Host:     hostPort,
			HostIP:   pf.HostIP,
			Protocol: pf.Protocol,
		})
	}

	ms := &state.MachineState{
		Name:           name,
		ProjectName:    d.Cfg.Name,
		ProjectDir:     d.Cfg.ProjectDir,
		Box:            boxMeta.Name,
		Arch:           spec.Arch,
		OSFamily:       boxMeta.OSFamily,
		Firmware:       fwMode,
		DiskBus:        diskBus,
		MachineType:    machineType,
		MgmtNICModel:   mgmtNICModel,
		SerialMode:     serialMode,
		SerialSocket:   serialSocket,
		QMPSocket:      filepath.Join(mdir, "qmp.sock"),
		SerialLog:      filepath.Join(mdir, "serial.log"),
		OverlayDisk:    overlayPath,
		UEFIVarsFile:   uefiVars,
		SeedISO:        seedISO,
		ExtraDisks:     extraDisks,
		SSHHost:        "127.0.0.1",
		SSHPort:        sshPort,
		SSHUser:        sshUser,
		SSHKeyPath:     privKeyPath,
		ForwardedPorts: fwdStates,
		Provisioned:    wasProvisioned,
		Snapshots:      snaps,
		SnapshotStack:  snapStack,
		CreatedAt:      createdAt,
	}
	return ms, nil
}

func (d *Driver) launchQEMUProcess(
	ctx context.Context,
	name string,
	spec config.MachineSpec,
	boxMeta *box.Metadata,
	ms *state.MachineState,
	swCli *l2switch.ControlClient,
) error {
	qemuBin, defaultMach, accel, cpuModel := ResolveAccelAndCPU(spec.Arch, spec.CPUModel, d.Host)
	diskBus, machineType, mgmtNICModel, serialMode, _ := ResolveMachineHardware(spec, boxMeta, defaultMach)
	ms.Accel = accel
	ms.DiskBus = diskBus
	ms.MachineType = machineType
	ms.MgmtNICModel = mgmtNICModel
	ms.SerialMode = serialMode

	_ = os.Remove(ms.QMPSocket)
	if ms.SerialSocket != "" {
		_ = os.Remove(ms.SerialSocket)
	}

	cacheOpt := "cache=writeback,aio=threads"
	switch spec.IOMode {
	case "direct":
		if runtime.GOOS == "linux" && supportsDirectIO(filepath.Dir(ms.OverlayDisk)) {
			cacheOpt = "cache=none,aio=native"
		} else {
			cacheOpt = "cache=none"
		}
	case "cached", "auto":
		cacheOpt = "cache=writeback,aio=threads"
	}

	args := []string{
		"-name", fmt.Sprintf("gorgon-%s-%s", d.Cfg.Name, name),
		"-machine", machineType,
		"-accel", accel,
		"-cpu", cpuModel,
		"-smp", strconv.Itoa(spec.CPUs),
		"-m", strconv.Itoa(spec.Memory),
		"-display", "none",
		"-qmp", fmt.Sprintf("unix:%s,server=on,wait=off", ms.QMPSocket),
	}

	if serialMode == "socket" && ms.SerialSocket != "" {
		args = append(args,
			"-chardev", fmt.Sprintf("socket,id=charserial0,path=%s,server=on,wait=off,logfile=%s,logappend=on", ms.SerialSocket, ms.SerialLog),
			"-serial", "chardev:charserial0",
		)
	} else {
		args = append(args, "-serial", fmt.Sprintf("file:%s", ms.SerialLog))
	}

	if boxMeta.OSFamily != "plan9" {
		args = append(args, "-device", "virtio-rng-pci")
	}

	if ms.Firmware == "uefi" {
		fwPair := d.Host.UEFIFirmware[spec.Arch]
		args = append(args, "-drive", fmt.Sprintf("if=pflash,format=raw,unit=0,readonly=on,file=%s", fwPair.CodePath))
		if ms.UEFIVarsFile != "" {
			args = append(args, "-drive", fmt.Sprintf("if=pflash,format=raw,unit=1,file=%s", ms.UEFIVarsFile))
		}
	}

	args = append(args, BuildStorageArgs(ms.OverlayDisk, diskBus, cacheOpt, spec.Disks, ms.ExtraDisks, ms.SeedISO)...)

	// Management NIC (eth0 / vio0 / vtnet0 / em0): QEMU user-mode SLIRP with loopback SSH and explicit forwarded ports.
	var netUser strings.Builder
	netUser.WriteString("user,id=mgmt0")
	for _, pf := range ms.ForwardedPorts {
		d.Logf("==> %s: Forwarding ports... %d (guest) => %s:%d (host) (%s)",
			name, pf.Guest, pf.HostIP, pf.Host, pf.Protocol)
		fmt.Fprintf(&netUser, ",hostfwd=%s:%s:%d-:%d", pf.Protocol, pf.HostIP, pf.Host, pf.Guest)
	}
	mgmtMAC := config.DeterministicMAC(d.Cfg.Name, name, 99)
	args = append(args,
		"-netdev", netUser.String(),
		"-device", fmt.Sprintf("%s,netdev=mgmt0,mac=%s", mgmtNICModel, mgmtMAC),
	)

	// Isolated L2 switch (or optional Linux bridge) NICs.
	for i, nic := range spec.NICs {
		nw := d.Cfg.Networks[nic.Network]
		netID := fmt.Sprintf("labnet%d", i+1)
		nicModel := nic.Model
		if nicModel == "" || nicModel == "auto" {
			nicModel = mgmtNICModel
		}
		switch nw.Mode {
		case "bridge":
			args = append(args,
				"-netdev", fmt.Sprintf("bridge,id=%s,br=%s", netID, nw.Bridge),
				"-device", fmt.Sprintf("%s,netdev=%s,mac=%s", nicModel, netID, nic.MAC),
			)
		default:
			if swCli == nil {
				return fmt.Errorf("qemu: L2 switch daemon unavailable for network %q", nic.Network)
			}
			epName := name
			if slices.ContainsFunc(spec.NICs[:i], func(prev config.NICSpec) bool { return prev.Network == nic.Network }) {
				epName = fmt.Sprintf("%s-nic%d", name, i+1)
			}
			listenAddr, err := swCli.EnsureEndpoint(ctx, nic.Network, epName, nw.MTU)
			if err != nil {
				return err
			}
			devOpts := fmt.Sprintf("%s,netdev=%s,mac=%s", nicModel, netID, nic.MAC)
			if nicModel == "virtio-net-pci" && nic.MTU > 1500 {
				devOpts += fmt.Sprintf(",host_mtu=%d", nic.MTU)
			}
			args = append(args,
				"-netdev", fmt.Sprintf("socket,id=%s,connect=%s", netID, listenAddr),
				"-device", devOpts,
			)
		}
	}

	// Optional rootless 9p synced folders for guests supporting VirtFS.
	if boxMeta.OSFamily != "openbsd" {
		for i, sf := range spec.SyncedFolders {
			if sf.Disabled || sf.Type != "9p" {
				continue
			}
			hostSrc := sf.Source
			if !filepath.IsAbs(hostSrc) {
				hostSrc = filepath.Join(d.Cfg.ProjectDir, hostSrc)
			}
			tag := fmt.Sprintf("gorgon9p%d", i)
			args = append(args,
				"-virtfs", fmt.Sprintf("local,path=%s,mount_tag=%s,security_model=mapped-xattr,id=%s", hostSrc, tag, tag),
			)
		}
	}

	args = append(args, spec.ExtraQEMUArgs...)

	d.Logf("==> %s: Booting %s (%d vCPUs, %d MiB RAM, accel=%s, bus=%s)...",
		name, qemuBin, spec.CPUs, spec.Memory, accel, diskBus)
	qLogPath := filepath.Join(d.Store.MachineDir(name), "qemu.log")
	qLog, err := os.OpenFile(qLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}

	cmd := exec.Command(qemuBin, args...)
	configureDetachedProcess(cmd)
	cmd.Stdout = qLog
	cmd.Stderr = qLog
	if err := cmd.Start(); err != nil {
		_ = qLog.Close()
		return fmt.Errorf("qemu: launch %s: %w", qemuBin, err)
	}
	ms.PID = cmd.Process.Pid
	_ = cmd.Process.Release()
	_ = qLog.Close()

	qCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	qc, err := qmp.Dial(qCtx, ms.QMPSocket)
	cancel()
	if err != nil {
		_ = terminatePID(ms.PID, true)
		rawLog, _ := os.ReadFile(qLogPath)
		return fmt.Errorf("qemu: QMP socket failed to initialize on %s: %w (%s)", name, err, strings.TrimSpace(string(rawLog)))
	}
	_ = qc.Close()

	return d.Store.SaveMachine(ms)
}

func (d *Driver) configureGuestNetwork(ctx context.Context, target provision.Target, osFamily string, spec config.MachineSpec) error {
	script := BuildGuestNetworkScript(osFamily, spec)
	if strings.TrimSpace(script) == "" {
		return nil
	}
	tBool := true
	return provision.RunShell(ctx, target, d.Cfg.ProjectDir, config.ProvisionSpec{
		Name:       "guest-network",
		Type:       "shell",
		Privileged: &tBool,
		Inline:     script,
	}, d.Stdout, d.Stderr)
}

func (d *Driver) runMachineProvision(
	ctx context.Context,
	name string,
	spec config.MachineSpec,
	ms *state.MachineState,
	opts UpOptions,
) error {
	if len(spec.Provision) == 0 {
		if !ms.Provisioned {
			ms.Provisioned = true
			return d.Store.SaveMachine(ms)
		}
		return nil
	}
	target := d.TargetFor(ms, spec)
	err := provision.Run(ctx, target, spec.Provision, provision.Options{
		ProjectDir:    d.Cfg.ProjectDir,
		ProvisionWith: opts.ProvisionWith,
		IsExplicitRun: opts.ForceProvision,
		AlreadyRan:    ms.Provisioned,
		Stdout:        d.Stdout,
		Stderr:        d.Stderr,
		Logf:          d.Logf,
	})
	if err != nil {
		return err
	}
	ms.Provisioned = true
	return d.Store.SaveMachine(ms)
}

func (d *Driver) checkHostBudget(targets []string) error {
	if d.Cfg.Limits.MaxMemoryMB <= 0 && d.Cfg.Limits.MaxCPUs <= 0 {
		return nil
	}
	wantSet := make(map[string]bool, len(targets))
	for _, n := range targets {
		wantSet[n] = true
	}

	ramSum := 0
	cpuSum := 0
	for _, n := range d.Cfg.MachineOrder {
		spec := d.Cfg.Machines[n]
		ms, _ := d.Store.LoadMachine(n)
		if wantSet[n] || state.InspectMachineStatus(ms) == state.StatusRunning {
			ramSum += spec.Memory
			cpuSum += spec.CPUs
		}
	}
	if d.Cfg.Limits.MaxMemoryMB > 0 && ramSum > d.Cfg.Limits.MaxMemoryMB {
		return fmt.Errorf("qemu: active+target VMs require %d MiB RAM, exceeding limits.max_memory_mb (%d MiB)",
			ramSum, d.Cfg.Limits.MaxMemoryMB)
	}
	if d.Cfg.Limits.MaxCPUs > 0 && cpuSum > d.Cfg.Limits.MaxCPUs {
		return fmt.Errorf("qemu: active+target VMs require %d vCPUs, exceeding limits.max_cpus (%d)",
			cpuSum, d.Cfg.Limits.MaxCPUs)
	}
	return nil
}

// RenderSSHConfig builds OpenSSH `Host` blocks for the requested machines (or all running machines).
func (d *Driver) RenderSSHConfig(names []string) (string, error) {
	var b strings.Builder
	for i, name := range names {
		spec := d.Cfg.Machines[name]
		ms, err := d.Store.LoadMachine(name)
		if err != nil {
			return "", err
		}
		if ms == nil || state.InspectMachineStatus(ms) != state.StatusRunning {
			return "", fmt.Errorf("qemu: machine %q is not running", name)
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(provision.FormatSSHConfig(name, d.TargetFor(ms, spec)))
	}
	return b.String(), nil
}

func (d *Driver) writeProjectSSHConfig() error {
	if d.Store.DotfileDir == "" {
		return nil
	}
	if err := os.MkdirAll(d.Store.DotfileDir, 0o755); err != nil {
		return err
	}
	var running []string
	for _, name := range d.Cfg.MachineOrder {
		ms, err := d.Store.LoadMachine(name)
		if err == nil && state.InspectMachineStatus(ms) == state.StatusRunning {
			running = append(running, name)
		}
	}
	dst := filepath.Join(d.Store.DotfileDir, "ssh_config")
	if len(running) == 0 {
		_ = os.Remove(dst)
		return nil
	}
	text, err := d.RenderSSHConfig(running)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, []byte(text), 0o600)
}

// PrimaryIP extracts the primary static IPv4/IPv6 address configured on a machine's first NIC, if any.
func PrimaryIP(spec config.MachineSpec) string {
	for _, nic := range spec.NICs {
		if pfx, err := netip.ParsePrefix(strings.TrimSpace(nic.IP)); err == nil {
			return pfx.Addr().String()
		}
	}
	return ""
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := fmt.Sprintf("%s.tmp-%d", dst, os.Getpid())
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func upsertSnapshotRecord(list []state.SnapshotRecord, rec state.SnapshotRecord) []state.SnapshotRecord {
	for i := range list {
		if list[i].Name == rec.Name {
			list[i] = rec
			return list
		}
	}
	return append(list, rec)
}

func findSnapshotRecord(list []state.SnapshotRecord, name string) (state.SnapshotRecord, bool) {
	for _, r := range list {
		if r.Name == name {
			return r, true
		}
	}
	return state.SnapshotRecord{}, false
}
