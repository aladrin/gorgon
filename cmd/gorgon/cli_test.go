package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestSanitizeSerialLogStripsTerminalWipes(t *testing.T) {
	t.Parallel()

	raw := []byte("\x1bc\x1b[H\x1b[2J\x1b[?25l\x1b]0;illumos loader\x07Loading unix...\r\n\x1b[37m\x1b[44mBooting...\x1b[m\r\n")
	clean := string(sanitizeSerialLog(raw))
	if strings.Contains(clean, "\x1b") || strings.Contains(clean, "\x07") || strings.Contains(clean, "\r") {
		t.Fatalf("expected all ESC/BEL/CR controls stripped, got %q", clean)
	}
	if !strings.Contains(clean, "Loading unix...\nBooting...\n") {
		t.Fatalf("expected boot lines preserved, got %q", clean)
	}
}

// TestHelperMockQEMU implements a minimal headless QEMU + QMP + SSH-port process for offline CLI lifecycle testing.
func TestHelperMockQEMU(t *testing.T) {
	if os.Getenv("GORGON_TEST_HELPER") != "qemu" {
		return
	}
	var qmpSock string
	var sshPort string
	var l2Addrs []string

	hostfwdRe := regexp.MustCompile(`hostfwd=tcp:127\.0\.0\.1:([0-9]+)-:22`)
	connectRe := regexp.MustCompile(`socket,id=[^,]+,connect=(127\.0\.0\.1:[0-9]+)`)

	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-qmp":
			if i+1 < len(args) {
				p := strings.TrimPrefix(args[i+1], "unix:")
				if idx := strings.IndexByte(p, ','); idx >= 0 {
					p = p[:idx]
				}
				qmpSock = p
			}
		case "-netdev":
			if i+1 < len(args) {
				if m := hostfwdRe.FindStringSubmatch(args[i+1]); m != nil {
					sshPort = m[1]
				}
				if m := connectRe.FindStringSubmatch(args[i+1]); m != nil {
					l2Addrs = append(l2Addrs, m[1])
				}
			}
		}
	}

	var sshLn net.Listener
	if sshPort != "" {
		if ln, err := net.Listen("tcp", "127.0.0.1:"+sshPort); err == nil {
			sshLn = ln
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					_ = c.Close()
				}
			}()
		}
	}
	defer func() {
		if sshLn != nil {
			_ = sshLn.Close()
		}
	}()

	var l2Conns []net.Conn
	for _, addr := range l2Addrs {
		if c, err := net.Dial("tcp", addr); err == nil {
			l2Conns = append(l2Conns, c)
		}
	}
	defer func() {
		for _, c := range l2Conns {
			_ = c.Close()
		}
	}()

	ln, err := net.Listen("unix", qmpSock)
	if err != nil {
		os.Exit(2)
	}
	defer ln.Close()

	quitCh := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte(`{"QMP":{"version":{"qemu":{"micro":0,"minor":2,"major":6},"package":"mock"},"capabilities":[]}}` + "\n"))
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					var req struct {
						Execute string `json:"execute"`
					}
					if json.Unmarshal(sc.Bytes(), &req) != nil {
						return
					}
					switch req.Execute {
					case "qmp_capabilities", "human-monitor-command":
						if req.Execute == "human-monitor-command" {
							_, _ = c.Write([]byte(`{"return":""}` + "\n"))
						} else {
							_, _ = c.Write([]byte(`{"return":{}}` + "\n"))
						}
					case "query-status":
						_, _ = c.Write([]byte(`{"return":{"running":true,"singlestep":false,"status":"running"}}` + "\n"))
					case "query-blockstats":
						_, _ = c.Write([]byte(`{"return":[{"device":"drive0","stats":{"rd_bytes":8192,"wr_bytes":0,"rd_operations":2,"wr_operations":0,"flush_operations":0}}]}` + "\n"))
					case "system_powerdown", "quit":
						_, _ = c.Write([]byte(`{"return":{}}` + "\n"))
						select {
						case <-quitCh:
						default:
							close(quitCh)
						}
						return
					}
				}
			}(conn)
		}
	}()

	<-quitCh
	os.Exit(0)
}

func TestEndToEndLifecycleWithMockQEMU(t *testing.T) {
	// Build the gorgon binary once so `_switchd` can also be spawned cleanly by Driver.
	tmp, err := os.MkdirTemp("/tmp", "gorgon-e2e-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })

	gorgonBin := filepath.Join(tmp, "gorgon")
	buildCmd := exec.Command("go", "build", "-o", gorgonBin, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build gorgon binary: %v (%s)", err, string(out))
	}

	// Wrapper scripts for mock qemu-system-x86_64, qemu-img, and ssh.
	mockQEMU := filepath.Join(tmp, "mock-qemu")
	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	mockQEMUScript := "#!/bin/sh\nexport GORGON_TEST_HELPER=qemu\nexec " + testExe + " -test.run=^TestHelperMockQEMU$ -- \"$@\"\n"
	if err := os.WriteFile(mockQEMU, []byte(mockQEMUScript), 0o755); err != nil {
		t.Fatal(err)
	}

	mockImg := filepath.Join(tmp, "mock-qemu-img")
	mockImgScript := "#!/bin/sh\n# Touch the target disk argument for create; succeed for snapshot operations.\nif [ \"$1\" = \"create\" ]; then\n  prev=\"\"\n  for a in \"$@\"; do\n    case \"$a\" in\n      *.qcow2|*.raw) touch \"$a\" ;;\n    esac\n  done\nfi\nexit 0\n"
	if err := os.WriteFile(mockImg, []byte(mockImgScript), 0o755); err != nil {
		t.Fatal(err)
	}

	provLog := filepath.Join(tmp, "provision.log")
	mockSSH := filepath.Join(tmp, "mock-ssh")
	mockSSHScript := "#!/bin/sh\nlast=\"\"\nfor a in \"$@\"; do last=\"$a\"; done\nif [ \"$last\" = \"true\" ]; then exit 0; fi\nexec /bin/sh -c \"$last\"\n"
	if err := os.WriteFile(mockSSH, []byte(mockSSHScript), 0o755); err != nil {
		t.Fatal(err)
	}

	homeDir := filepath.Join(tmp, "home")
	projDir := filepath.Join(tmp, "lab")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}

	fakeBase := filepath.Join(tmp, "base.qcow2")
	if err := os.WriteFile(fakeBase, []byte("fake-qcow2-base"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GORGON_HOME", homeDir)
	t.Setenv("GORGON_CWD", projDir)
	t.Setenv("GORGON_QEMU_BIN", mockQEMU)
	t.Setenv("GORGON_QEMU_IMG", mockImg)
	t.Setenv("GORGON_SSH_BIN", mockSSH)

	run := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), gorgonBin, args...)
		cmd.Dir = projDir
		var out bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &out
		if err := cmd.Run(); err != nil {
			t.Fatalf("gorgon %v failed: %v\n%s", args, err, out.String())
		}
		return out.String()
	}

	// 1. Add local box and write gorgon.yaml with L2 network + run=once provisioner.
	run("box", "add", "--file", fakeBase, "rockylinux/9")
	boxList := run("box", "list")
	if !strings.Contains(boxList, "rockylinux/9") {
		t.Fatalf("expected rockylinux/9 in box list:\n%s", boxList)
	}

	manifest := `
name: e2e-lab
box: rockylinux/9
cpus: 1
memory: 512
synced_folders:
  - disabled: true
networks:
  lab-lan:
    subnet: 10.240.101.0/24
    mtu: 9000
machines:
  node1:
    primary: true
    nics:
      - network: lab-lan
        ip: 10.240.101.10/24
    provision:
      - type: shell
        privileged: false
        inline: "echo ran >> ` + provLog + `"
`
	if err := os.WriteFile(filepath.Join(projDir, "gorgon.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}

	run("validate")

	// 2. First `up` must boot VM, connect to _switchd, and run provisioner once.
	run("up")
	rawCount, err := os.ReadFile(provLog)
	if err != nil || len(strings.Split(strings.TrimSpace(string(rawCount)), "\n")) != 1 {
		t.Fatalf("expected provisioner to run once on initial up, got %q (err=%v)", string(rawCount), err)
	}

	// 3. Second `up` on running VM must be idempotent and skip run=once provisioner.
	run("up")
	rawCount, _ = os.ReadFile(provLog)
	if len(strings.Split(strings.TrimSpace(string(rawCount)), "\n")) != 1 {
		t.Fatalf("expected second `up` not to re-run provisioner, got %q", string(rawCount))
	}

	// 4. Explicit `provision` must re-run provisioner.
	run("provision")
	rawCount, _ = os.ReadFile(provLog)
	if len(strings.Split(strings.TrimSpace(string(rawCount)), "\n")) != 2 {
		t.Fatalf("expected `gorgon provision` to re-run provisioner, got %q", string(rawCount))
	}

	// 5. Verify status, global-status, ssh-config, port, snapshot push/pop, and stats --json.
	stOut := run("status")
	if !strings.Contains(stOut, "running") {
		t.Fatalf("expected running status:\n%s", stOut)
	}
	gsOut := run("global-status")
	if !strings.Contains(gsOut, "node1") {
		t.Fatalf("expected node1 in global-status:\n%s", gsOut)
	}
	sshCfg := run("ssh-config")
	if !strings.Contains(sshCfg, "Host node1") || !strings.Contains(sshCfg, "User gorgon") {
		t.Fatalf("expected Host node1 with User gorgon in ssh-config:\n%s", sshCfg)
	}
	portOut := strings.TrimSpace(run("port", "--guest", "22"))
	if portOut == "" {
		t.Fatalf("expected forwarded guest port 22")
	}

	run("snapshot", "push")
	snapList := run("snapshot", "list")
	if !strings.Contains(snapList, "push_") {
		t.Fatalf("expected pushed snapshot in list:\n%s", snapList)
	}
	run("snapshot", "pop")

	statsJSON := run("stats", "--json")
	if !strings.Contains(statsJSON, `"wr_bytes": 0`) || !strings.Contains(statsJSON, `"network": "lab-lan"`) {
		t.Fatalf("unexpected stats --json output:\n%s", statsJSON)
	}

	// 6. Halt and destroy -f must clean up both VM and _switchd.
	run("halt")
	stHalted := run("status")
	if !strings.Contains(stHalted, "poweroff") {
		t.Fatalf("expected poweroff after halt:\n%s", stHalted)
	}
	run("destroy", "-f", "node1")
	stDestroyed := run("status")
	if !strings.Contains(stDestroyed, "not created") {
		t.Fatalf("expected not created after destroy:\n%s", stDestroyed)
	}
}
