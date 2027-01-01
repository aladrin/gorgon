package iso9660

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildNoCloudRockRidgeRRIP1991A(t *testing.T) {
	t.Parallel()

	seed := NoCloudSeed{
		InstanceID:    "i-gorgon-rocky9",
		Hostname:      "hogs-lab",
		UserData:      "#cloud-config\nusers:\n  - name: gorgon\n",
		NetworkConfig: "version: 2\nethernets:\n  eth0:\n    dhcp4: true\n",
	}
	img, err := BuildNoCloud(seed)
	if err != nil {
		t.Fatalf("BuildNoCloud: %v", err)
	}
	if len(img)%SectorSize != 0 {
		t.Fatalf("image size %d not aligned to %d", len(img), SectorSize)
	}

	volID, files, err := ReadFiles(img)
	if err != nil {
		t.Fatalf("ReadFiles: %v", err)
	}
	if volID != "cidata" {
		t.Fatalf("volume ID = %q, want %q", volID, "cidata")
	}
	for _, want := range []string{"meta-data", "user-data", "network-config"} {
		f, ok := files[want]
		if !ok {
			t.Fatalf("missing Rock Ridge file %q in %v", want, files)
		}
		if f.Mode != 0o644 {
			t.Fatalf("%s mode = %04o, want 0644", want, f.Mode)
		}
	}
	if !strings.Contains(string(files["meta-data"].Data), "local-hostname: hogs-lab") {
		t.Fatalf("unexpected meta-data:\n%s", string(files["meta-data"].Data))
	}
	if string(files["user-data"].Data) != seed.UserData {
		t.Fatalf("user-data mismatch")
	}
	if string(files["network-config"].Data) != seed.NetworkConfig {
		t.Fatalf("network-config mismatch")
	}
}

func TestExtractPathAndStreamToFile(t *testing.T) {
	t.Parallel()

	seed := NoCloudSeed{
		InstanceID: "i-devuan-extract",
		Hostname:   "devuan-excalibur",
		UserData:   "#cloud-config\nhostname: devuan-excalibur\n",
	}
	img, err := BuildNoCloud(seed)
	if err != nil {
		t.Fatalf("BuildNoCloud: %v", err)
	}
	got, err := ExtractPath(bytes.NewReader(img), int64(len(img)), "user-data")
	if err != nil {
		t.Fatalf("ExtractPath(user-data): %v", err)
	}
	if string(got) != seed.UserData {
		t.Fatalf("ExtractPath mismatch: got %q, want %q", string(got), seed.UserData)
	}
	if _, err := ExtractPath(bytes.NewReader(img), int64(len(img)), "missing-file"); err == nil {
		t.Fatalf("expected error on missing ISO path")
	}

	tmp := t.TempDir()
	isoFile := filepath.Join(tmp, "seed.iso")
	outFile := filepath.Join(tmp, "user-data.out")
	if err := os.WriteFile(isoFile, img, 0o644); err != nil {
		t.Fatal(err)
	}
	n, err := ExtractPathToFile(isoFile, "user-data", outFile)
	if err != nil || int(n) != len(seed.UserData) {
		t.Fatalf("ExtractPathToFile: n=%d err=%v", n, err)
	}
	diskBytes, err := os.ReadFile(outFile)
	if err != nil || string(diskBytes) != seed.UserData {
		t.Fatalf("ExtractPathToFile content mismatch: %q (err=%v)", string(diskBytes), err)
	}
}
