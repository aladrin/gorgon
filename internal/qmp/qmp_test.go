package qmp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQMPClientHandshakeEventsBlockStatsAndSnapshots(t *testing.T) {
	t.Parallel()

	sockDir, err := os.MkdirTemp("/tmp", "gorgon-qmp-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "qmp.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	defer ln.Close()

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		_, _ = conn.Write([]byte(`{"QMP":{"version":{"qemu":{"micro":0,"minor":2,"major":6},"package":"Debian"},"capabilities":["oob"]}}` + "\n"))
		sc := bufio.NewScanner(conn)
		negotiated := false
		for sc.Scan() {
			var req struct {
				Execute   string            `json:"execute"`
				Arguments map[string]string `json:"arguments"`
			}
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				return
			}
			switch req.Execute {
			case "qmp_capabilities":
				negotiated = true
				_, _ = conn.Write([]byte(`{"return":{}}` + "\n"))
			case "query-status":
				if !negotiated {
					_, _ = conn.Write([]byte(`{"error":{"class":"CommandNotFound","desc":"capabilities not negotiated"}}` + "\n"))
					continue
				}
				// Inject async event before response to verify event skipping.
				_, _ = conn.Write([]byte(`{"timestamp":{"seconds":1700000000,"microseconds":1},"event":"RESUME"}` + "\n"))
				_, _ = conn.Write([]byte(`{"return":{"running":true,"singlestep":false,"status":"running"}}` + "\n"))
			case "query-blockstats":
				_, _ = conn.Write([]byte(`{"return":[{"device":"virtio0","stats":{"rd_bytes":4096,"wr_bytes":0,"rd_operations":1,"wr_operations":0,"flush_operations":0},"parent":{"node-name":"file0","stats":{"rd_bytes":4096,"wr_bytes":0,"rd_operations":1,"wr_operations":0,"flush_operations":0}}}]}` + "\n"))
			case "human-monitor-command":
				cmd := req.Arguments["command-line"]
				if strings.HasPrefix(cmd, "loadvm missing") {
					_, _ = conn.Write([]byte(`{"return":"Error: Device 'virtio0' does not have the requested snapshot 'missing'\r\n"}` + "\n"))
				} else {
					_, _ = conn.Write([]byte(`{"return":""}` + "\n"))
				}
			case "quit":
				_, _ = conn.Write([]byte(`{"return":{}}` + "\n"))
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cli, err := Dial(ctx, sockPath)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cli.Close()

	if cli.GreetingVersion() != "6.2.0" {
		t.Fatalf("GreetingVersion = %q, want 6.2.0", cli.GreetingVersion())
	}

	st, err := cli.QueryStatus(ctx)
	if err != nil || !st.Running || st.Status != "running" {
		t.Fatalf("QueryStatus: st=%+v err=%v", st, err)
	}
	if evs := cli.DrainEvents(); len(evs) != 1 || evs[0].Name != "RESUME" {
		t.Fatalf("expected 1 buffered RESUME event, got %+v", evs)
	}

	bs, err := cli.QueryBlockStats(ctx)
	if err != nil || len(bs) != 1 || bs[0].Device != "virtio0" || bs[0].WriteBytes != 0 {
		t.Fatalf("QueryBlockStats: bs=%+v err=%v", bs, err)
	}

	if err := cli.SaveVM(ctx, "clean-base"); err != nil {
		t.Fatalf("SaveVM: %v", err)
	}
	if err := cli.LoadVM(ctx, "missing"); !errors.Is(err, ErrHMPFailed) {
		t.Fatalf("expected ErrHMPFailed on missing snapshot, got %v", err)
	}
	if err := cli.Quit(ctx); err != nil {
		t.Fatalf("Quit: %v", err)
	}
	<-serverDone
}
