package provision

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aladrin/gorgon/internal/config"
)

func TestFileMultiSourceTarAndShellProvisionerViaMockSSH(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	projDir := filepath.Join(tmp, "proj")
	remoteRoot := filepath.Join(tmp, "remote-fs")
	if err := os.MkdirAll(filepath.Join(projDir, "include"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(remoteRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(projDir, "Makefile"), []byte("all:\n\ttrue\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "include", "hogs_abi.h"), []byte("#define HOGS_ABI 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "bootstrap.sh"), []byte("#!/bin/sh\nprintf 'HELLO=%s ARG=%s\\n' \"$GREETING\" \"$1\" > \"$REMOTE_MARKER\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Fake ssh wrapper that executes the final remote shell command argument locally on standard sh.
	fakeSSH := filepath.Join(tmp, "fake-ssh")
	fakeSSHBody := "#!/bin/sh\nlast=\"\"\nfor arg in \"$@\"; do last=\"$arg\"; done\nexec /bin/sh -c \"$last\"\n"
	if err := os.WriteFile(fakeSSH, []byte(fakeSSHBody), 0o755); err != nil {
		t.Fatal(err)
	}

	target := Target{
		MachineName: "hogs-lab",
		Host:        "127.0.0.1",
		Port:        2222,
		User:        "root",
		KeyPath:     "/tmp/id_ed25519",
		SSHBin:      fakeSSH,
	}

	sshCfg := FormatSSHConfig("hogs-lab", target)
	if !strings.Contains(sshCfg, "Host hogs-lab") || !strings.Contains(sshCfg, "Port 2222") {
		t.Fatalf("unexpected ssh-config:\n%s", sshCfg)
	}

	destDir := filepath.Join(remoteRoot, "hogs-src")
	markerFile := filepath.Join(remoteRoot, "marker.txt")
	tBool := true
	fBool := false

	specs := []config.ProvisionSpec{
		{
			Name:        "upload-tree",
			Type:        "file",
			Run:         "once",
			Privileged:  &fBool,
			Sources:     []string{"Makefile", "include/hogs_abi.h"},
			Destination: destDir,
		},
		{
			Name:       "bootstrap",
			Type:       "shell",
			Run:        "once",
			Privileged: &tBool,
			Path:       "bootstrap.sh",
			Args:       []string{"ok"},
			Env: map[string]string{
				"GREETING":      "gorgon",
				"REMOTE_MARKER": markerFile,
			},
		},
	}

	var outBuf bytes.Buffer
	err := Run(context.Background(), target, specs, Options{
		ProjectDir: projDir,
		Stdout:     &outBuf,
		Stderr:     &outBuf,
	})
	if err != nil {
		t.Fatalf("provision.Run: %v (out=%s)", err, outBuf.String())
	}

	if raw, err := os.ReadFile(filepath.Join(destDir, "include", "hogs_abi.h")); err != nil || !strings.Contains(string(raw), "HOGS_ABI 1") {
		t.Fatalf("expected nested relative header uploaded, got %q (err=%v)", string(raw), err)
	}
	if raw, err := os.ReadFile(markerFile); err != nil || strings.TrimSpace(string(raw)) != "HELLO=gorgon ARG=ok" {
		t.Fatalf("unexpected shell marker %q (err=%v)", string(raw), err)
	}

	// Verify run=once skips when AlreadyRan=true and IsExplicitRun=false.
	_ = os.Remove(markerFile)
	err = Run(context.Background(), target, specs, Options{
		ProjectDir:    projDir,
		AlreadyRan:    true,
		IsExplicitRun: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(markerFile); !os.IsNotExist(err) {
		t.Fatalf("expected run=once provisioner to skip on second `up` without --provision")
	}
}
