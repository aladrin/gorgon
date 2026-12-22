package state

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreSaveLoadGlobalIndexAndPortAllocator(t *testing.T) {
	home := t.TempDir()
	proj := t.TempDir()
	t.Setenv("GORGON_HOME", home)
	t.Setenv("GORGON_DOTFILE_PATH", "")

	store, err := Open(proj)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	overlayPath := filepath.Join(proj, ".gorgon", "machines", "hogs-lab", "disk.qcow2")
	if err := os.MkdirAll(filepath.Dir(overlayPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlayPath, []byte("qcow2-stub"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Hold an ephemeral listener so AllocateLoopbackPort skips occupied ports cleanly.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	occPort := occupied.Addr().(*net.TCPAddr).Port

	gotPort, err := store.AllocateLoopbackPort(occPort, occPort)
	if err != nil {
		t.Fatalf("AllocateLoopbackPort: %v", err)
	}
	if gotPort == occPort {
		t.Fatalf("expected allocator to skip occupied port %d", occPort)
	}

	ms := &MachineState{
		Name:        "hogs-lab",
		ProjectName: "hogs",
		Box:         "rockylinux/9",
		Arch:        "amd64",
		Firmware:    "bios",
		Accel:       "kvm",
		PID:         os.Getpid(),
		OverlayDisk: overlayPath,
		SSHHost:     "127.0.0.1",
		SSHPort:     gotPort,
		SSHUser:     "vagrant",
		Provisioned: true,
	}
	if err := store.SaveMachine(ms); err != nil {
		t.Fatalf("SaveMachine: %v", err)
	}

	loaded, err := store.LoadMachine("hogs-lab")
	if err != nil || loaded == nil {
		t.Fatalf("LoadMachine: loaded=%v err=%v", loaded, err)
	}
	if InspectMachineStatus(loaded) != StatusRunning {
		t.Fatalf("expected StatusRunning for live PID, got %q", InspectMachineStatus(loaded))
	}
	if !loaded.Provisioned {
		t.Fatalf("expected Provisioned=true from action_provision sentinel")
	}

	idx, err := store.ListGlobalIndex(false)
	if err != nil || len(idx) != 1 {
		t.Fatalf("ListGlobalIndex: got %v (err=%v)", idx, err)
	}
	if idx[0].State != StatusRunning || idx[0].SSHPort != gotPort {
		t.Fatalf("unexpected global index entry: %+v", idx[0])
	}

	if err := store.RemoveMachine("hogs-lab"); err != nil {
		t.Fatalf("RemoveMachine: %v", err)
	}
	idxAfter, err := store.ListGlobalIndex(true)
	if err != nil || len(idxAfter) != 0 {
		t.Fatalf("expected empty global index after RemoveMachine, got %v (err=%v)", idxAfter, err)
	}
}
