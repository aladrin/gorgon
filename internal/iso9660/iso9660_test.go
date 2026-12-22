package iso9660

import (
	"strings"
	"testing"
)

func TestBuildNoCloudRockRidgeRRIP1991A(t *testing.T) {
	t.Parallel()

	seed := NoCloudSeed{
		InstanceID:    "i-gorgon-rocky9",
		Hostname:      "hogs-lab",
		UserData:      "#cloud-config\nusers:\n  - name: vagrant\n",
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
