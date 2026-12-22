package box

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aladrin/gorgon/internal/config"
	"github.com/aladrin/gorgon/internal/signify"
)

func TestLookupChecksumBSDAndGNUFormats(t *testing.T) {
	t.Parallel()

	payload := []byte("rocky-9-cloud-fixture")
	sum256 := sha256.Sum256(payload)
	hex256 := hex.EncodeToString(sum256[:])
	sum512 := sha512.Sum512(payload)
	hex512 := hex.EncodeToString(sum512[:])

	bsdManifest := fmt.Sprintf("# Rocky 9 checksum\nSHA256 (Rocky-9-GenericCloud.qcow2) = %s\n", hex256)
	algo, got, err := LookupChecksum([]byte(bsdManifest), "Rocky-9-GenericCloud.qcow2")
	if err != nil || algo != "sha256" || got != hex256 {
		t.Fatalf("BSD LookupChecksum: algo=%s got=%s err=%v", algo, got, err)
	}

	gnuManifest := fmt.Sprintf("%s  debian-12-genericcloud-amd64.qcow2\n", hex512)
	algo, got, err = LookupChecksum([]byte(gnuManifest), "debian-12-genericcloud-amd64.qcow2")
	if err != nil || algo != "sha512" || got != hex512 {
		t.Fatalf("GNU LookupChecksum: algo=%s got=%s err=%v", algo, got, err)
	}
}

func TestEmbeddedOpenBSD80SignifyPublicKey(t *testing.T) {
	t.Parallel()

	pub, err := signify.ParsePublicKey([]byte(OpenBSD80BaseSignifyPub))
	if err != nil {
		t.Fatalf("ParsePublicKey(OpenBSD80BaseSignifyPub): %v", err)
	}
	if len(pub.PublicKey) != 32 {
		t.Fatalf("expected 32-byte Ed25519 key, got %d", len(pub.PublicKey))
	}
}

func TestRunOpenBSDSerialAutoinstallHandshake(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	simScript := filepath.Join(tmp, "sim-openbsd-serial.sh")
	scriptBody := `#!/bin/sh
set -eu
printf 'disk: hd0+ hd1+*\n>> OpenBSD/amd64 BOOT 3.68\nboot> '
IFS= read -r cmd1
[ "$cmd1" = "stty com0 115200" ] || { echo "bad cmd1: $cmd1" >&2; exit 2; }
printf 'boot> '
IFS= read -r cmd2
[ "$cmd2" = "set tty com0" ] || { echo "bad cmd2: $cmd2" >&2; exit 3; }
printf 'switching console to com>> OpenBSD/amd64 BOOT 3.68\nboot> \n0\n'
IFS= read -r cmd3
[ -z "$cmd3" ] || { echo "expected empty enter after com0 switch, got: $cmd3" >&2; exit 4; }
printf 'booting hd0a:/bsd...\nWelcome to the OpenBSD/amd64 8.0 installation program.\n(I)nstall, (U)pgrade, (A)utoinstall or (S)hell? '
IFS= read -r cmd4
[ "$cmd4" = "a" ] || { echo "bad cmd4: $cmd4" >&2; exit 5; }
printf 'Response file location? [] '
IFS= read -r cmd5
[ "$cmd5" = "http://10.0.2.2:18080/install.conf" ] || { echo "bad cmd5: $cmd5" >&2; exit 6; }
printf 'Fetching http://10.0.2.2:18080/install.conf\nCONGRATULATIONS! Your OpenBSD install has been successfully completed!\n'
`
	if err := os.WriteFile(simScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	logPath := filepath.Join(tmp, "autoinstall.log")
	if err := runOpenBSDSerialAutoinstall(ctx, "/bin/sh", []string{simScript}, "http://10.0.2.2:18080/install.conf", logPath); err != nil {
		t.Fatalf("runOpenBSDSerialAutoinstall failed: %v", err)
	}
}

func TestManagerEnsureDownloadRangeResumeVerifyAndKeygen(t *testing.T) {
	t.Parallel()

	imgBytes := []byte("qcow2-golden-fixture-bytes-for-gorgon-range-resume-verification")
	sum256 := sha256.Sum256(imgBytes)
	hex256 := hex.EncodeToString(sum256[:])

	var calls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/resumable.qcow2", func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(imgBytes)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(imgBytes[:20])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
				}
			}
			return
		}
		if r.Header.Get("Range") == "bytes=20-" {
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(imgBytes[20:])
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(imgBytes)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	root := t.TempDir()
	mgr := NewManager(filepath.Join(root, "boxes"), filepath.Join(root, "keys"), nil)

	privPath, pubKey, err := mgr.EnsureLabKeyPair()
	if err != nil {
		t.Fatalf("EnsureLabKeyPair: %v", err)
	}
	if !strings.HasPrefix(pubKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected public key %q", pubKey)
	}
	if fi, err := os.Stat(privPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 private key at %s", privPath)
	}

	badCustom := map[string]config.BoxSpec{
		"test/bad": {
			URL:    srv.URL + "/resumable.qcow2",
			SHA256: strings.Repeat("0", 64),
			Arch:   "amd64",
		},
	}
	if _, err := mgr.Ensure(context.Background(), "test/bad", "amd64", badCustom); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}

	calls.Store(0)
	custom := map[string]config.BoxSpec{
		"test/debian12": {
			URL:      srv.URL + "/resumable.qcow2",
			SHA256:   hex256,
			OSFamily: "debian",
			Arch:     "amd64",
		},
	}
	meta, err := mgr.Ensure(context.Background(), "test/debian12", "amd64", custom)
	if err != nil {
		t.Fatalf("Ensure with Range resume: %v", err)
	}
	if calls.Load() < 2 {
		t.Fatalf("expected >= 2 HTTP requests for Range resume, got %d", calls.Load())
	}
	if meta.VerifiedBy != "pinned-sha256" || meta.SHA256 != hex256 {
		t.Fatalf("unexpected cached metadata: %+v", meta)
	}

	boxes, err := mgr.List()
	if err != nil || len(boxes) != 1 || boxes[0].Name != "test/debian12" {
		t.Fatalf("List: boxes=%+v err=%v", boxes, err)
	}

	installConf := BuildOpenBSDInstallConf("carp-rtr-01", pubKey)
	if !strings.Contains(installConf, "Network interface to configure = vio0") ||
		!strings.Contains(installConf, "Which disk do you wish to initialize = done") ||
		!strings.Contains(installConf, "Set name(s) = done") ||
		!strings.Contains(installConf, "Change the default console to com0 = yes") {
		t.Fatalf("unexpected OpenBSD install.conf:\n%s", installConf)
	}
}
