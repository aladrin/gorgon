package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSingleMachineHogsStyleAndUpwardDiscovery(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	subDir := filepath.Join(root, "kernel", "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"Makefile", "bootstrap.sh"} {
		if err := os.WriteFile(filepath.Join(root, rel), []byte("#!/bin/sh\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	yamlText := `
name: hogs
box: rockylinux/9
cpus: 2
memory: 1536
synced_folders:
  - disabled: true
provision:
  - type: shell
    privileged: false
    inline: "mkdir -p /tmp/hogs-src"
  - type: file
    sources:
      - Makefile
      - bootstrap.sh
    destination: /tmp/hogs-src
  - type: shell
    name: bootstrap
    path: bootstrap.sh
`
	manifestPath := filepath.Join(root, "gorgon.yaml")
	if err := os.WriteFile(manifestPath, []byte(yamlText), 0o644); err != nil {
		t.Fatal(err)
	}

	found, err := FindManifest("", subDir)
	if err != nil {
		t.Fatalf("FindManifest upward from %s: %v", subDir, err)
	}
	if found != manifestPath {
		t.Fatalf("FindManifest got %q, want %q", found, manifestPath)
	}

	cfg, err := LoadFile(found, true)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if len(cfg.Machines) != 1 {
		t.Fatalf("expected 1 synthesized default machine, got %d", len(cfg.Machines))
	}
	def := cfg.Machines["default"]
	if def.CPUs != 2 || def.Memory != 1536 || def.Box != "rockylinux/9" {
		t.Fatalf("unexpected default machine specs: %+v", def)
	}
	if def.SSH == nil || def.SSH.Username != DefaultSSHUser || def.SSH.UsernameExplicit {
		t.Fatalf("expected implicit default SSH user %q, got %+v", DefaultSSHUser, def.SSH)
	}
	if len(def.Provision) != 3 {
		t.Fatalf("expected 3 provision steps, got %d", len(def.Provision))
	}
	if *def.Provision[0].Privileged {
		t.Fatalf("expected step 0 privileged=false")
	}
	if *def.Provision[1].Privileged {
		t.Fatalf("expected file step default privileged=false")
	}
	if !*def.Provision[2].Privileged {
		t.Fatalf("expected shell step default privileged=true")
	}
}

func TestMultiMachineTopologyLimitsAndTargetResolution(t *testing.T) {
	t.Parallel()

	yamlText := `
name: goblin-lab
limits:
  max_memory_mb: 5376
  max_cpus: 8
networks:
  lab-wan:
    subnet: 10.240.1.0/24
  lab-lan:
    subnet: 10.240.101.0/24
    mtu: 9000
machines:
  carp-rtr-01:
    box: openbsd/8.0
    memory: 512
    cpus: 1
    nics:
      - network: lab-wan
        ip: 10.240.1.2/24
      - network: lab-lan
        ip: 10.240.101.2/24
  ctrl-sim:
    primary: true
    box: debian/bookworm64
    memory: 1536
    cpus: 2
    nics:
      - network: lab-lan
        ip: 10.240.101.5/24
  linux-arm64-01:
    box: debian/bookworm-arm64
    memory: 768
    cpus: 1
    nics:
      - network: lab-lan
        ip: 10.240.101.20/24
`
	cfg, err := Parse([]byte(yamlText), "/tmp/goblin/gorgon.yaml", false)
	if err != nil {
		t.Fatalf("Parse multi-machine config: %v", err)
	}
	if cfg.MachineOrder[0] != "ctrl-sim" {
		t.Fatalf("expected primary machine ctrl-sim first in MachineOrder, got %v", cfg.MachineOrder)
	}
	if cfg.Machines["linux-arm64-01"].Arch != "arm64" {
		t.Fatalf("expected arm64 arch inference, got %q", cfg.Machines["linux-arm64-01"].Arch)
	}
	if cfg.Machines["carp-rtr-01"].NICs[1].MTU != 9000 {
		t.Fatalf("expected NIC MTU 9000 inherited from lab-lan, got %d", cfg.Machines["carp-rtr-01"].NICs[1].MTU)
	}
	ctrl := cfg.Machines["ctrl-sim"]
	if len(ctrl.SyncedFolders) != 1 || ctrl.SyncedFolders[0].Destination != DefaultSyncedFolder {
		t.Fatalf("expected default synced folder %q, got %+v", DefaultSyncedFolder, ctrl.SyncedFolders)
	}

	sshTarget, err := cfg.ResolveTargets(nil, true, false)
	if err != nil || len(sshTarget) != 1 || sshTarget[0] != "ctrl-sim" {
		t.Fatalf("ResolveTargets singleTarget expected [ctrl-sim], got %v (err=%v)", sshTarget, err)
	}

	explicitSSH, err := Parse([]byte("name: custom-ssh\nbox: debian/trixie64\nssh:\n  username: admin\n"), "", false)
	if err != nil {
		t.Fatalf("Parse explicit ssh username: %v", err)
	}
	gotSSH := explicitSSH.Machines["default"].SSH
	if gotSSH == nil || gotSSH.Username != "admin" || !gotSSH.UsernameExplicit {
		t.Fatalf("expected explicit SSH username=admin (UsernameExplicit=true), got %+v", gotSSH)
	}

	// Exceeding swapless host memory budget must fail validation.
	overBudget := `
name: over-budget
limits:
  max_memory_mb: 1024
machines:
  n1:
    box: rockylinux/9
    memory: 768
  n2:
    box: rockylinux/9
    memory: 768
`
	if _, err := Parse([]byte(overBudget), "", false); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on RAM budget overflow, got %v", err)
	}
}
