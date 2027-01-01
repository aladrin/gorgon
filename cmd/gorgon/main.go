package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/aladrin/gorgon"
	"github.com/aladrin/gorgon/internal/box"
	"github.com/aladrin/gorgon/internal/config"
	"github.com/aladrin/gorgon/internal/l2switch"
	"github.com/aladrin/gorgon/internal/provision"
	"github.com/aladrin/gorgon/internal/qemu"
	"github.com/aladrin/gorgon/internal/state"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runCLI(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "gorgon: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	var manifestFlag string
	idx := 0
	for idx < len(args) {
		a := args[idx]
		switch {
		case (a == "-f" || a == "--file") && idx+1 < len(args):
			manifestFlag = args[idx+1]
			idx += 2
		case strings.HasPrefix(a, "--file="):
			manifestFlag = strings.TrimPrefix(a, "--file=")
			idx++
		case a == "-h" || a == "--help":
			printUsage(stdout)
			return nil
		case a == "-v" || a == "--version":
			fmt.Fprintf(stdout, "gorgon %s (%s/%s)\n", gorgon.Version(), runtime.GOOS, runtime.GOARCH)
			return nil
		default:
			goto dispatch
		}
	}

dispatch:
	rest := args[idx:]
	if len(rest) == 0 {
		printUsage(stdout)
		return nil
	}

	sub := rest[0]
	subArgs := rest[1:]

	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return nil
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "gorgon %s (%s/%s)\n", gorgon.Version(), runtime.GOOS, runtime.GOARCH)
		return nil
	case "_switchd":
		return cmdSwitchDaemon(ctx, subArgs)
	case "init":
		return cmdInit(subArgs, stdout)
	case "doctor":
		return cmdDoctor(subArgs, stdout)
	case "global-status":
		return cmdGlobalStatus(subArgs, stdout)
	case "box":
		return cmdBox(ctx, manifestFlag, subArgs, stdout)
	case "validate":
		return cmdValidate(manifestFlag, subArgs, stdout)
	case "up":
		return cmdUp(ctx, manifestFlag, subArgs, stdout, stderr)
	case "provision":
		return cmdProvision(ctx, manifestFlag, subArgs, stdout, stderr)
	case "halt", "down":
		return cmdHalt(ctx, manifestFlag, subArgs, stdout, stderr)
	case "reload":
		return cmdReload(ctx, manifestFlag, subArgs, stdout, stderr)
	case "destroy":
		return cmdDestroy(ctx, manifestFlag, subArgs, stdin, stdout, stderr)
	case "status":
		return cmdStatus(manifestFlag, subArgs, stdout)
	case "ssh":
		return cmdSSH(manifestFlag, subArgs, stdin, stdout, stderr)
	case "ssh-config":
		return cmdSSHConfig(manifestFlag, subArgs, stdout)
	case "console":
		return cmdConsole(ctx, manifestFlag, subArgs, stdin, stdout, stderr)
	case "port":
		return cmdPort(manifestFlag, subArgs, stdout)
	case "rsync":
		return cmdRsync(ctx, manifestFlag, subArgs, stdout, stderr)
	case "snapshot":
		return cmdSnapshot(ctx, manifestFlag, subArgs, stdout, stderr)
	case "stats", "blockstats", "netstats":
		return cmdStats(ctx, manifestFlag, subArgs, stdout)
	case "chaos":
		return cmdChaos(ctx, manifestFlag, subArgs, stdout)
	case "pcap":
		return cmdPCAP(ctx, manifestFlag, subArgs, stdout)
	default:
		return fmt.Errorf("unknown command %q (run 'gorgon help')", sub)
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage: gorgon [-f gorgon.yaml] <command> [args]

VM Lifecycle Commands:
  init [box]                 Initialize a new gorgon.yaml in the current directory
  up [vm...]                 Start and provision virtual machines
  ssh [vm] [-c cmd]          Connect to a virtual machine via SSH
  ssh-config [vm...]         Output OpenSSH configuration for running machines
  console [vm] [--log]       Attach to a guest serial console socket (detach with Ctrl+])
  provision [vm...]          Run configured file and shell provisioners
  halt [vm...] [-f]          Shut down running virtual machines
  reload [vm...]             Restart machines and apply updated gorgon.yaml settings
  destroy [vm...] [-f]       Stop and delete all traces of virtual machines
  status [vm...]             Output state of machines in this workspace
  global-status [--prune]    Output state of all active Gorgon machines for this user
  port [vm]                  Display guest => host forwarded port mappings
  rsync [vm...]              Synchronize rsync folders to running machines
  snapshot <subcommand>      Manage VM snapshots (save, restore, list, delete, push, pop)
  box <subcommand>           Manage boxes (list, add [--file|--vagrant], remove, catalog)
  validate                   Validate gorgon.yaml syntax, limits, and referenced paths

Testbed Telemetry & Chaos Extensions:
  doctor [--json]            Verify host QEMU, KVM/HVF, UEFI firmware, and SSH readiness
  stats [--json] [--reset]   Query QMP query-blockstats and L2 switch protocol/byte counters
  chaos <set|clear|status>   Inject or clear rootless L2 latency, packet loss, or port drops
  pcap <start|stop>          Capture switched L2 Ethernet traffic to a .pcap file
  version                    Print Gorgon version
`)
}

func loadWorkspace(manifestFlag string, checkFiles bool, stdout, stderr io.Writer) (*config.Config, *state.Store, *qemu.Driver, error) {
	mPath, err := config.FindManifest(manifestFlag, "")
	if err != nil {
		return nil, nil, nil, err
	}
	cfg, err := config.LoadFile(mPath, checkFiles)
	if err != nil {
		return nil, nil, nil, err
	}
	store, err := state.Open(cfg.ProjectDir)
	if err != nil {
		return nil, nil, nil, err
	}
	logf := func(format string, args ...any) {
		fmt.Fprintf(stdout, format+"\n", args...)
	}
	drv, err := qemu.NewDriver(cfg, store, logf)
	if err != nil {
		return nil, nil, nil, err
	}
	drv.Stdout = stdout
	drv.Stderr = stderr
	return cfg, store, drv, nil
}

func cmdSwitchDaemon(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("_switchd", flag.ContinueOnError)
	sockPath := fs.String("socket", "", "UNIX control socket path")
	pidFile := fs.String("pidfile", "", "PID file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*sockPath) == "" {
		return errors.New("_switchd: --socket is required")
	}
	if *pidFile != "" {
		_ = os.WriteFile(*pidFile, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o644)
		defer func() { _ = os.Remove(*pidFile) }()
	}
	sw := l2switch.NewSwitch()
	srv, err := l2switch.StartControlServer(sw, *sockPath)
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return srv.Close()
	case <-srv.Done():
		return nil
	}
}

func cmdInit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	force := fs.Bool("f", false, "overwrite existing gorgon.yaml")
	minimal := fs.Bool("m", false, "write minimal gorgon.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	boxName := "rockylinux/9"
	if fs.NArg() > 0 {
		boxName = fs.Arg(0)
	}
	dst := "gorgon.yaml"
	if !*force {
		if _, err := os.Stat(dst); err == nil {
			return fmt.Errorf("%s already exists (pass -f to overwrite)", dst)
		}
	}
	memMB := 1536
	switch box.InferOSFamily(boxName) {
	case "illumos", "solaris":
		memMB = 3072
	}
	var body string
	if *minimal {
		body = fmt.Sprintf("box: %s\n", boxName)
	} else {
		body = fmt.Sprintf(`# Gorgon declarative QEMU environment
version: 1
box: %s
cpus: 2
memory: %d

synced_folders:
  - disabled: true

# provision:
#   - type: shell
#     inline: "uname -a"
`, boxName, memMB)
	}
	if err := os.WriteFile(dst, []byte(body), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "A `gorgon.yaml` has been placed in this directory. You are now\nready to `gorgon up` your first virtual environment!\n")
	return nil
}

func cmdDoctor(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "emit JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rep := qemu.InspectHost()
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	fmt.Fprintf(stdout, "Host:        %s/%s (native accel: %s, ready: %v)\n", rep.HostOS, rep.HostArch, rep.NativeAccel, rep.Ready)
	for _, k := range []string{"qemu-system-x86_64", "qemu-system-aarch64", "qemu-img", "ssh", "ssh-keygen", "rsync"} {
		v := rep.Binaries[k]
		if v == "" {
			v = "MISSING"
		}
		fmt.Fprintf(stdout, "  %-20s %s\n", k+":", v)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		if fw, ok := rep.UEFIFirmware[arch]; ok {
			fmt.Fprintf(stdout, "  uefi/%-15s %s\n", arch+":", fw.CodePath)
		} else {
			fmt.Fprintf(stdout, "  uefi/%-15s MISSING\n", arch+":")
		}
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(stdout, "Warning: %s\n", w)
	}
	return nil
}

func cmdValidate(manifestFlag string, args []string, stdout io.Writer) error {
	mPath, err := config.FindManifest(manifestFlag, "")
	if err != nil {
		return err
	}
	cfg, err := config.LoadFile(mPath, true)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "`%s` validated successfully (%d machine(s)).\n", filepath.Base(mPath), len(cfg.Machines))
	return nil
}

func cmdGlobalStatus(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("global-status", flag.ContinueOnError)
	prune := fs.Bool("prune", false, "prune invalid/removed entries")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	store, err := state.Open("")
	if err != nil {
		return err
	}
	entries, err := store.ListGlobalIndex(*prune)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(entries)
	}
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "id\tname\tprovider\tstate\tdirectory")
	fmt.Fprintln(tw, "--------------------------------------------------------------------")
	for _, e := range entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", e.ID, e.Name, e.Provider, e.State, e.ProjectDir)
	}
	if len(entries) == 0 {
		fmt.Fprintln(tw, "There are no active Gorgon environments for this user.")
	}
	return tw.Flush()
}

func cmdBox(ctx context.Context, manifestFlag string, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gorgon box <list|catalog|add|remove> [args]")
	}
	store, err := state.Open("")
	if err != nil {
		return err
	}
	logf := func(format string, args ...any) {
		fmt.Fprintf(stdout, format+"\n", args...)
	}
	mgr := box.NewManager(store.BoxesDir, store.KeysDir, logf)

	var customBoxes map[string]config.BoxSpec
	if mPath, err := config.FindManifest(manifestFlag, ""); err == nil {
		if cfg, err := config.LoadFile(mPath, false); err == nil {
			customBoxes = cfg.Boxes
		}
	}

	switch args[0] {
	case "list":
		list, err := mgr.List()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Fprintln(stdout, "There are currently no installed boxes! Use `gorgon box add` or `gorgon up`.")
			return nil
		}
		for _, b := range list {
			extra := b.VerifiedBy
			if b.InitSystem != "" {
				extra += ", init=" + b.InitSystem
			}
			if b.DiskBus != "" {
				extra += ", bus=" + b.DiskBus
			}
			if b.NICModel != "" {
				extra += ", nic=" + b.NICModel
			}
			fmt.Fprintf(stdout, "%-30s (%s, %s, %s)\n", b.Name, b.Arch, b.OSFamily, extra)
		}
		return nil

	case "catalog":
		for _, c := range box.BuiltinCatalog() {
			fmt.Fprintf(stdout, "%-26s %-6s %-8s %s\n", c.Name, c.Arch, c.Format, c.URL)
		}
		return nil

	case "add":
		fs := flag.NewFlagSet("box add", flag.ContinueOnError)
		arch := fs.String("arch", "", "guest architecture (amd64 or arm64)")
		fileSrc := fs.String("file", "", "import local .qcow2/.img/.vmdk/.vdi/.box file")
		vagrantTag := fs.String("vagrant", "", "pull and convert <org>/<box> from HCP Vagrant registry")
		provider := fs.String("provider", "", "preferred Vagrant provider (libvirt, qemu, virtualbox)")
		boxVer := fs.String("version", "", "specific Vagrant box version")
		osFam := fs.String("os-family", "", "OS family override (debian, el, suse, arch, openbsd, freebsd, dragonfly, netbsd, illumos, solaris, plan9)")
		fw := fs.String("firmware", "", "firmware (bios or uefi)")
		diskBus := fs.String("disk-bus", "", "root disk bus override (virtio, lsi, scsi, sata, nvme)")
		nicModel := fs.String("nic-model", "", "management NIC model override (virtio-net-pci, e1000)")
		machType := fs.String("machine-type", "", "QEMU machine type override (q35, pc, virt)")
		force := fs.Bool("f", false, "re-download or overwrite existing cached box")
		forceLong := fs.Bool("force", false, "re-download or overwrite existing cached box")

		ordered := reorderFlagsFirst(args[1:], map[string]bool{"-f": true, "--force": true})
		if err := fs.Parse(ordered); err != nil {
			return err
		}
		isForce := *force || *forceLong

		name := ""
		if fs.NArg() >= 1 {
			name = fs.Arg(0)
		} else if strings.TrimSpace(*vagrantTag) != "" {
			name = strings.TrimSpace(*vagrantTag)
		} else {
			return errors.New("usage: gorgon box add [--arch amd64|arm64] [--file path | --vagrant org/box] [name]")
		}

		targetArch := strings.ToLower(strings.TrimSpace(*arch))
		if targetArch == "" {
			lowerProbe := strings.ToLower(name + " " + *vagrantTag)
			if strings.Contains(lowerProbe, "arm64") || strings.Contains(lowerProbe, "aarch64") {
				targetArch = "arm64"
			} else {
				targetArch = "amd64"
			}
		}

		if *fileSrc != "" {
			_, err := mgr.AddFileWithOptions(ctx, *fileSrc, box.ImportOptions{
				Name:        name,
				Arch:        targetArch,
				OSFamily:    *osFam,
				Firmware:    *fw,
				DiskBus:     *diskBus,
				NICModel:    *nicModel,
				MachineType: *machType,
			})
			return err
		}

		if strings.TrimSpace(*vagrantTag) != "" {
			if !isForce {
				if _, err := mgr.Inspect(name, targetArch); err == nil {
					fmt.Fprintf(stdout, "==> box: '%s' (%s) is already cached (pass -f to re-download).\n", box.CanonicalName(name), targetArch)
					return nil
				}
			}
			_, err := mgr.AddVagrantCloud(ctx, box.VagrantPullOptions{
				Tag:         *vagrantTag,
				AliasName:   name,
				Version:     *boxVer,
				Provider:    *provider,
				Arch:        targetArch,
				OSFamily:    *osFam,
				Firmware:    *fw,
				DiskBus:     *diskBus,
				NICModel:    *nicModel,
				MachineType: *machType,
			})
			return err
		}

		if isForce {
			_ = mgr.Remove(name, targetArch)
		}
		_, err := mgr.Ensure(ctx, name, targetArch, customBoxes)
		return err

	case "remove":
		fs := flag.NewFlagSet("box remove", flag.ContinueOnError)
		arch := fs.String("arch", "amd64", "guest architecture")
		ordered := reorderFlagsFirst(args[1:], nil)
		if err := fs.Parse(ordered); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return errors.New("usage: gorgon box remove [--arch amd64|arm64] <name>")
		}
		name := fs.Arg(0)
		if err := mgr.Remove(name, *arch); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Removed box '%s' (%s).\n", name, *arch)
		return nil

	default:
		return fmt.Errorf("unknown box subcommand %q", args[0])
	}
}

func cmdUp(ctx context.Context, manifestFlag string, args []string, stdout, stderr io.Writer) error {
	runProv := true
	forceProv := false
	var provWith []string
	var targets []string

	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--provision":
			runProv = true
			forceProv = true
		case args[i] == "--no-provision":
			runProv = false
			forceProv = false
		case args[i] == "--provision-with" && i+1 < len(args):
			provWith = append(provWith, args[i+1])
			runProv = true
			forceProv = true
			i++
		case strings.HasPrefix(args[i], "--provision-with="):
			provWith = append(provWith, strings.TrimPrefix(args[i], "--provision-with="))
			runProv = true
			forceProv = true
		case strings.HasPrefix(args[i], "-"):
			return fmt.Errorf("up: unknown flag %q", args[i])
		default:
			targets = append(targets, args[i])
		}
	}

	cfg, _, drv, err := loadWorkspace(manifestFlag, runProv, stdout, stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(targets, false, false)
	if err != nil {
		return err
	}
	return drv.Up(ctx, names, qemu.UpOptions{
		RunProvision:   runProv,
		ForceProvision: forceProv,
		ProvisionWith:  provWith,
	})
}

func cmdProvision(ctx context.Context, manifestFlag string, args []string, stdout, stderr io.Writer) error {
	var provWith []string
	var targets []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--provision-with" && i+1 < len(args):
			provWith = append(provWith, args[i+1])
			i++
		case strings.HasPrefix(args[i], "--provision-with="):
			provWith = append(provWith, strings.TrimPrefix(args[i], "--provision-with="))
		case strings.HasPrefix(args[i], "-"):
			return fmt.Errorf("provision: unknown flag %q", args[i])
		default:
			targets = append(targets, args[i])
		}
	}
	cfg, _, drv, err := loadWorkspace(manifestFlag, true, stdout, stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(targets, false, true)
	if err != nil {
		return err
	}
	return drv.Provision(ctx, names, provWith)
}

func cmdHalt(ctx context.Context, manifestFlag string, args []string, stdout, stderr io.Writer) error {
	force := false
	var targets []string
	for _, a := range args {
		switch a {
		case "-f", "--force":
			force = true
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("halt: unknown flag %q", a)
			}
			targets = append(targets, a)
		}
	}
	cfg, _, drv, err := loadWorkspace(manifestFlag, false, stdout, stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(targets, false, true)
	if err != nil {
		return err
	}
	return drv.Halt(ctx, names, force)
}

func cmdReload(ctx context.Context, manifestFlag string, args []string, stdout, stderr io.Writer) error {
	runProv := false
	var provWith []string
	var targets []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--provision":
			runProv = true
		case args[i] == "--no-provision":
			runProv = false
		case args[i] == "--provision-with" && i+1 < len(args):
			provWith = append(provWith, args[i+1])
			runProv = true
			i++
		default:
			targets = append(targets, args[i])
		}
	}
	cfg, _, drv, err := loadWorkspace(manifestFlag, runProv, stdout, stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(targets, false, true)
	if err != nil {
		return err
	}
	return drv.Reload(ctx, names, qemu.UpOptions{
		RunProvision:   runProv,
		ForceProvision: runProv,
		ProvisionWith:  provWith,
	})
}

func cmdDestroy(ctx context.Context, manifestFlag string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	force := false
	var targets []string
	for _, a := range args {
		switch a {
		case "-f", "--force":
			force = true
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("destroy: unknown flag %q", a)
			}
			targets = append(targets, a)
		}
	}
	cfg, store, drv, err := loadWorkspace(manifestFlag, false, stdout, stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(targets, false, true)
	if err != nil {
		return err
	}

	if !force {
		rd := bufio.NewReader(stdin)
		var confirmed []string
		for _, n := range names {
			ms, _ := store.LoadMachine(n)
			if state.InspectMachineStatus(ms) == state.StatusNotCreated {
				fmt.Fprintf(stdout, "==> %s: VM not created. Moving on...\n", n)
				continue
			}
			fmt.Fprintf(stdout, "    %s: Are you sure you want to destroy the '%s' VM? [y/N] ", n, n)
			ans, _ := rd.ReadString('\n')
			ans = strings.ToLower(strings.TrimSpace(ans))
			if ans == "y" || ans == "yes" {
				confirmed = append(confirmed, n)
			}
		}
		names = confirmed
	}
	if len(names) == 0 {
		return nil
	}
	return drv.Destroy(ctx, names)
}

func cmdStatus(manifestFlag string, args []string, stdout io.Writer) error {
	asJSON := false
	var targets []string
	for _, a := range args {
		if a == "--json" {
			asJSON = true
		} else {
			targets = append(targets, a)
		}
	}
	cfg, store, _, err := loadWorkspace(manifestFlag, false, stdout, os.Stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(targets, false, true)
	if err != nil {
		return err
	}

	type row struct {
		Name    string              `json:"name"`
		State   state.MachineStatus `json:"state"`
		Box     string              `json:"box"`
		Arch    string              `json:"arch"`
		SSHPort int                 `json:"ssh_port,omitempty"`
		LANIP   string              `json:"lan_ip,omitempty"`
		PID     int                 `json:"pid,omitempty"`
	}
	rows := make([]row, 0, len(names))
	for _, n := range names {
		spec := cfg.Machines[n]
		ms, _ := store.LoadMachine(n)
		r := row{
			Name:  n,
			State: state.InspectMachineStatus(ms),
			Box:   spec.Box,
			Arch:  spec.Arch,
			LANIP: qemu.PrimaryIP(spec),
		}
		if ms != nil && r.State == state.StatusRunning {
			r.SSHPort = ms.SSHPort
			r.PID = ms.PID
		}
		rows = append(rows, r)
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	}

	fmt.Fprintln(stdout, "Current machine states:")
	fmt.Fprintln(stdout)
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		extra := "(qemu)"
		if r.SSHPort > 0 {
			if r.LANIP != "" {
				extra = fmt.Sprintf("(qemu, ssh 127.0.0.1:%d, lan %s)", r.SSHPort, r.LANIP)
			} else {
				extra = fmt.Sprintf("(qemu, ssh 127.0.0.1:%d)", r.SSHPort)
			}
		}
		fmt.Fprintf(tw, "%s\t%s %s\n", r.Name, r.State, extra)
	}
	return tw.Flush()
}

func cmdSSH(manifestFlag string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	var cmdStr string
	var vmArg []string
	var extraSSH []string

	for i := 0; i < len(args); i++ {
		switch {
		case (args[i] == "-c" || args[i] == "--command") && i+1 < len(args):
			cmdStr = args[i+1]
			i++
		case args[i] == "--":
			extraSSH = append(extraSSH, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(args[i], "-"):
			return fmt.Errorf("ssh: unknown flag %q", args[i])
		default:
			vmArg = append(vmArg, args[i])
		}
	}

	cfg, store, drv, err := loadWorkspace(manifestFlag, false, stdout, stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(vmArg, true, true)
	if err != nil {
		return err
	}
	name := names[0]
	ms, err := store.LoadMachine(name)
	if err != nil || state.InspectMachineStatus(ms) != state.StatusRunning {
		return fmt.Errorf("machine %q is not running (run 'gorgon up %s')", name, name)
	}

	target := drv.TargetFor(ms, cfg.Machines[name])
	sshArgs := extraSSH
	sshArgs = append(sshArgs, target.BaseSSHArgs(cmdStr != "")...)
	if cmdStr != "" {
		sshArgs = append(sshArgs, cmdStr)
	}

	c := exec.Command(drv.SSHBin, sshArgs...)
	c.Stdin = stdin
	c.Stdout = stdout
	c.Stderr = stderr
	return c.Run()
}

func cmdSSHConfig(manifestFlag string, args []string, stdout io.Writer) error {
	var hostAlias string
	var targets []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--host" && i+1 < len(args) {
			hostAlias = args[i+1]
			i++
		} else {
			targets = append(targets, args[i])
		}
	}
	cfg, store, drv, err := loadWorkspace(manifestFlag, false, stdout, os.Stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(targets, false, true)
	if err != nil {
		return err
	}
	if len(names) == 1 && hostAlias != "" {
		ms, err := store.LoadMachine(names[0])
		if err != nil || state.InspectMachineStatus(ms) != state.StatusRunning {
			return fmt.Errorf("machine %q is not running", names[0])
		}
		fmt.Fprint(stdout, provision.FormatSSHConfig(hostAlias, drv.TargetFor(ms, cfg.Machines[names[0]])))
		return nil
	}
	out, err := drv.RenderSSHConfig(names)
	if err != nil {
		return err
	}
	fmt.Fprint(stdout, out)
	return nil
}

func cmdConsole(ctx context.Context, manifestFlag string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("console", flag.ContinueOnError)
	showLog := fs.Bool("log", false, "print serial.log instead of attaching to live socket")
	rawLog := fs.Bool("raw", false, "emit unmodified ANSI/control bytes with --log")
	cooked := fs.Bool("cooked", false, "do not switch host TTY into raw mode")
	ordered := reorderFlagsFirst(args, map[string]bool{
		"--log": true, "-log": true,
		"--raw": true, "-raw": true,
		"--cooked": true, "-cooked": true,
	})
	if err := fs.Parse(ordered); err != nil {
		return err
	}

	cfg, store, _, err := loadWorkspace(manifestFlag, false, stdout, stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(fs.Args(), true, true)
	if err != nil {
		return err
	}
	name := names[0]
	ms, err := store.LoadMachine(name)
	if err != nil || ms == nil || state.InspectMachineStatus(ms) == state.StatusNotCreated {
		return fmt.Errorf("machine %q is not created", name)
	}

	if *showLog {
		raw, err := os.ReadFile(ms.SerialLog)
		if err != nil {
			return err
		}
		if !*rawLog {
			raw = sanitizeSerialLog(raw)
		}
		_, err = stdout.Write(raw)
		return err
	}

	if state.InspectMachineStatus(ms) != state.StatusRunning {
		return fmt.Errorf("machine %q is not running (run 'gorgon up %s')", name, name)
	}
	if strings.TrimSpace(ms.SerialSocket) == "" {
		return fmt.Errorf("machine %q has serial_mode=%q (set 'serial_mode: socket' in gorgon.yaml or pass --log)",
			name, ms.SerialMode)
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", ms.SerialSocket)
	if err != nil {
		return fmt.Errorf("console: connect %s: %w", ms.SerialSocket, err)
	}
	defer conn.Close()

	fmt.Fprintf(stdout, "Connected to %s serial console (Escape character is ^])\n", name)

	restoreTTY := func() {}
	if !*cooked {
		if f, ok := stdin.(*os.File); ok {
			if fi, sErr := f.Stat(); sErr == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
				saveCmd := exec.Command("stty", "-g")
				saveCmd.Stdin = f
				if savedBytes, gErr := saveCmd.Output(); gErr == nil {
					saved := strings.TrimSpace(string(savedBytes))
					rawCmd := exec.Command("stty", "raw", "-echo")
					rawCmd.Stdin = f
					if rawCmd.Run() == nil && saved != "" {
						restoreTTY = func() {
							rst := exec.Command("stty", saved)
							rst.Stdin = f
							_ = rst.Run()
						}
					}
				}
			}
		}
	}
	defer restoreTTY()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(stdout, conn)
	}()

	go func() {
		buf := make([]byte, 256)
		for {
			n, rErr := stdin.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if esc := strings.IndexByte(string(chunk), 0x1d); esc >= 0 {
					if esc > 0 {
						_, _ = conn.Write(chunk[:esc])
					}
					_ = conn.Close()
					return
				}
				if _, wErr := conn.Write(chunk); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		_ = conn.Close()
		<-done
	case <-done:
	}
	return nil
}

// sanitizeSerialLog strips ANSI/CSI/OSC escape sequences and raw carriage-return/BEL
// controls from stored guest serial logs so boot loaders cannot clear host scrollback.
func sanitizeSerialLog(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		b := raw[i]
		if b == 0x1b {
			i++
			if i >= len(raw) {
				break
			}
			switch {
			case raw[i] == '[':
				i++
				for i < len(raw) && raw[i] >= 0x20 && raw[i] <= 0x3f {
					i++
				}
				if i < len(raw) && raw[i] >= 0x40 && raw[i] <= 0x7e {
					i++
				}
			case raw[i] == ']':
				i++
				for i < len(raw) {
					if raw[i] == 0x07 || raw[i] == '\n' {
						if raw[i] == 0x07 {
							i++
						}
						break
					}
					if raw[i] == 0x1b && i+1 < len(raw) && raw[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
			case raw[i] >= 0x20 && raw[i] <= 0x2f:
				for i < len(raw) && raw[i] >= 0x20 && raw[i] <= 0x2f {
					i++
				}
				if i < len(raw) && raw[i] >= 0x30 && raw[i] <= 0x7e {
					i++
				}
			case raw[i] >= 0x30 && raw[i] <= 0x7e:
				i++
			}
			continue
		}
		if b == '\n' || b == '\t' || (b >= 0x20 && b != 0x7f) {
			out = append(out, b)
		}
		i++
	}
	return out
}

func cmdPort(manifestFlag string, args []string, stdout io.Writer) error {
	var guestQuery int
	var targets []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--guest" && i+1 < len(args) {
			v, err := strconv.Atoi(args[i+1])
			if err != nil {
				return err
			}
			guestQuery = v
			i++
		} else {
			targets = append(targets, args[i])
		}
	}
	cfg, store, _, err := loadWorkspace(manifestFlag, false, stdout, os.Stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(targets, true, true)
	if err != nil {
		return err
	}
	ms, err := store.LoadMachine(names[0])
	if err != nil || ms == nil || state.InspectMachineStatus(ms) != state.StatusRunning {
		return fmt.Errorf("machine %q is not running", names[0])
	}
	for _, pf := range ms.ForwardedPorts {
		if guestQuery > 0 {
			if pf.Guest == guestQuery {
				fmt.Fprintln(stdout, pf.Host)
				return nil
			}
			continue
		}
		fmt.Fprintf(stdout, "    %d (guest) => %d (host) (%s)\n", pf.Guest, pf.Host, pf.Protocol)
	}
	if guestQuery > 0 {
		return fmt.Errorf("guest port %d is not forwarded on %s", guestQuery, names[0])
	}
	return nil
}

func cmdRsync(ctx context.Context, manifestFlag string, args []string, stdout, stderr io.Writer) error {
	cfg, store, drv, err := loadWorkspace(manifestFlag, false, stdout, stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(args, false, true)
	if err != nil {
		return err
	}
	for _, n := range names {
		ms, err := store.LoadMachine(n)
		if err != nil || state.InspectMachineStatus(ms) != state.StatusRunning {
			return fmt.Errorf("machine %q is not running", n)
		}
		spec := cfg.Machines[n]
		if err := provision.SyncRsyncFolders(ctx, drv.TargetFor(ms, spec), cfg.ProjectDir, spec.SyncedFolders, drv.Logf); err != nil {
			return err
		}
	}
	return nil
}

func cmdSnapshot(ctx context.Context, manifestFlag string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gorgon snapshot <save|restore|list|delete|push|pop> [vm] [name]")
	}
	cfg, store, drv, err := loadWorkspace(manifestFlag, false, stdout, stderr)
	if err != nil {
		return err
	}

	sub := args[0]
	rest := args[1:]

	resolveVMAndSnap := func(positional []string) (vmName, snapName string, err error) {
		switch len(positional) {
		case 1:
			vms, rErr := cfg.ResolveTargets(nil, true, true)
			if rErr != nil {
				return "", "", rErr
			}
			return vms[0], positional[0], nil
		case 2:
			vms, rErr := cfg.ResolveTargets([]string{positional[0]}, true, true)
			if rErr != nil {
				return "", "", rErr
			}
			return vms[0], positional[1], nil
		default:
			return "", "", fmt.Errorf("usage: gorgon snapshot %s [vm] <snapshot-name>", sub)
		}
	}

	switch sub {
	case "save":
		vm, snap, err := resolveVMAndSnap(rest)
		if err != nil {
			return err
		}
		return drv.SnapshotSave(ctx, vm, snap)

	case "restore":
		vm, snap, err := resolveVMAndSnap(rest)
		if err != nil {
			return err
		}
		return drv.SnapshotRestore(ctx, vm, snap)

	case "delete":
		vm, snap, err := resolveVMAndSnap(rest)
		if err != nil {
			return err
		}
		return drv.SnapshotDelete(ctx, vm, snap)

	case "list":
		names, err := cfg.ResolveTargets(rest, false, true)
		if err != nil {
			return err
		}
		for _, n := range names {
			ms, _ := store.LoadMachine(n)
			if ms == nil || len(ms.Snapshots) == 0 {
				fmt.Fprintf(stdout, "==> %s: No snapshots taken.\n", n)
				continue
			}
			fmt.Fprintf(stdout, "==> %s:\n", n)
			for _, s := range ms.Snapshots {
				mode := "disk"
				if s.LiveQMP {
					mode = "live-qmp"
				}
				fmt.Fprintf(stdout, "  %s (%s)\n", s.Name, mode)
			}
		}
		return nil

	case "push":
		names, err := cfg.ResolveTargets(rest, false, true)
		if err != nil {
			return err
		}
		return drv.SnapshotPush(ctx, names)

	case "pop":
		names, err := cfg.ResolveTargets(rest, false, true)
		if err != nil {
			return err
		}
		return drv.SnapshotPop(ctx, names)

	default:
		return fmt.Errorf("unknown snapshot subcommand %q", sub)
	}
}

func cmdStats(ctx context.Context, manifestFlag string, args []string, stdout io.Writer) error {
	asJSON := false
	reset := false
	var targets []string
	for _, a := range args {
		switch a {
		case "--json":
			asJSON = true
		case "--reset":
			reset = true
		default:
			targets = append(targets, a)
		}
	}
	cfg, _, drv, err := loadWorkspace(manifestFlag, false, stdout, os.Stderr)
	if err != nil {
		return err
	}
	names, err := cfg.ResolveTargets(targets, false, true)
	if err != nil {
		return err
	}
	st, err := drv.CollectStats(ctx, names, reset)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	for _, m := range st.Machines {
		fmt.Fprintf(stdout, "Machine %s (%s):\n", m.Name, m.Status)
		for _, b := range m.BlockStats {
			fmt.Fprintf(stdout, "  %-10s rd=%dB (%d ops)  wr=%dB (%d ops)\n",
				b.Device, b.ReadBytes, b.ReadOperations, b.WriteBytes, b.WriteOperations)
		}
	}
	for _, nw := range st.Networks {
		fmt.Fprintf(stdout, "Network %s (mtu=%d, macs=%d, ingress=%dB, drops=%d, ssh22=%d, mesh9944=%d, roce4791=%d)\n",
			nw.Network, nw.MTU, nw.LearnedMACs, nw.IngressBytes, nw.ChaosDrops,
			nw.Proto.TCPPort22Frames, nw.Proto.TCPPort9944Frames, nw.Proto.UDPPort4791Frames)
	}
	return nil
}

func cmdChaos(ctx context.Context, manifestFlag string, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gorgon chaos <set|clear|status> [flags]")
	}
	_, _, drv, err := loadWorkspace(manifestFlag, false, stdout, os.Stderr)
	if err != nil {
		return err
	}
	cli := l2switch.NewControlClient(drv.SwitchSocketPath())

	switch args[0] {
	case "set":
		fs := flag.NewFlagSet("chaos set", flag.ContinueOnError)
		netName := fs.String("network", "", "target L2 network name (required)")
		endpoint := fs.String("vm", "", "optional target machine/endpoint name")
		delayMs := fs.Int("delay-ms", 0, "one-way frame delay in ms")
		jitterMs := fs.Int("jitter-ms", 0, "delay jitter in ms")
		lossPct := fs.Float64("loss-pct", 0, "packet loss percentage (0..100)")
		dropTCP := fs.String("drop-tcp", "", "comma-separated TCP ports to blackhole (e.g. 9944)")
		dropUDP := fs.String("drop-udp", "", "comma-separated UDP ports to blackhole (e.g. 4791)")
		dropMcast := fs.Bool("drop-multicast", false, "drop L2 multicast (preserving ARP broadcast)")
		linkDown := fs.Bool("link-down", false, "drop all traffic on target")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *netName == "" {
			return errors.New("chaos set: --network is required")
		}
		tcpPorts, err := parsePortList(*dropTCP)
		if err != nil {
			return err
		}
		udpPorts, err := parsePortList(*dropUDP)
		if err != nil {
			return err
		}
		return cli.SetChaos(ctx, *netName, *endpoint, l2switch.ChaosRule{
			DelayMs:       *delayMs,
			JitterMs:      *jitterMs,
			LossPct:       *lossPct,
			DropTCPPorts:  tcpPorts,
			DropUDPPorts:  udpPorts,
			DropMulticast: *dropMcast,
			LinkDown:      *linkDown,
		})

	case "clear":
		fs := flag.NewFlagSet("chaos clear", flag.ContinueOnError)
		netName := fs.String("network", "", "optional network name (clears all when omitted)")
		endpoint := fs.String("vm", "", "optional machine/endpoint name")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return cli.ClearChaos(ctx, *netName, *endpoint)

	case "status":
		fabs, err := cli.Stats(ctx, "", false)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(fabs)

	default:
		return fmt.Errorf("unknown chaos subcommand %q", args[0])
	}
}

func cmdPCAP(ctx context.Context, manifestFlag string, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gorgon pcap <start|stop> --network <name> [--out file.pcap]")
	}
	_, _, drv, err := loadWorkspace(manifestFlag, false, stdout, os.Stderr)
	if err != nil {
		return err
	}
	cli := l2switch.NewControlClient(drv.SwitchSocketPath())

	switch args[0] {
	case "start":
		fs := flag.NewFlagSet("pcap start", flag.ContinueOnError)
		netName := fs.String("network", "", "L2 network to capture")
		outPath := fs.String("out", "", "output .pcap file path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *netName == "" || *outPath == "" {
			return errors.New("pcap start requires --network and --out")
		}
		absOut, err := filepath.Abs(*outPath)
		if err != nil {
			return err
		}
		if err := cli.StartPCAP(ctx, *netName, absOut); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Capturing L2 network %q to %s\n", *netName, absOut)
		return nil

	case "stop":
		fs := flag.NewFlagSet("pcap stop", flag.ContinueOnError)
		netName := fs.String("network", "", "L2 network to stop capturing")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *netName == "" {
			return errors.New("pcap stop requires --network")
		}
		return cli.StopPCAP(ctx, *netName)

	default:
		return fmt.Errorf("unknown pcap subcommand %q", args[0])
	}
}

func reorderFlagsFirst(args []string, boolFlags map[string]bool) []string {
	var flags []string
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			isBool := boolFlags[a] || a == "-h" || a == "--help"
			if !strings.Contains(a, "=") && !isBool && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func parsePortList(csv string) ([]uint16, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	var out []uint16
	for _, p := range strings.Split(csv, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.Atoi(p)
		if err != nil || v <= 0 || v > 65535 {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		out = append(out, uint16(v))
	}
	return out, nil
}
