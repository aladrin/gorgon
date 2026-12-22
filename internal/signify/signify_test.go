package signify

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSignifyVerifyNamedPartFileAndTamperRejection(t *testing.T) {
	t.Parallel()

	pubRaw, privRaw, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var keyNum [8]byte
	if _, err := rand.Read(keyNum[:]); err != nil {
		t.Fatal(err)
	}

	pubBytes, err := FormatPublicKey("openbsd 8.0 base test key", keyNum, pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(pubBytes)
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}

	tmp := t.TempDir()
	img := filepath.Join(tmp, "install80.img")
	partImg := filepath.Join(tmp, "install80.img.part-12345")
	payload := []byte("OpenBSD-8.0-install-fixture")
	if err := os.WriteFile(img, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(partImg, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := FileSHA256(img)
	if err != nil {
		t.Fatal(err)
	}

	manifest := []byte("SHA256 (install80.img) = " + digest + "\n")
	sigFile, err := SignEmbedded("verify with test key", keyNum, privRaw, manifest)
	if err != nil {
		t.Fatal(err)
	}

	got, err := VerifyFile(img, sigFile, pub)
	if err != nil || got != digest {
		t.Fatalf("VerifyFile: got=%s err=%v", got, err)
	}

	gotPart, err := VerifyFileNamed(partImg, "install80.img", sigFile, pub)
	if err != nil || gotPart != digest {
		t.Fatalf("VerifyFileNamed on .part file: got=%s err=%v", gotPart, err)
	}

	tampered := append([]byte(nil), sigFile...)
	tampered[len(tampered)-3] ^= 0x01
	if _, err := VerifyFile(img, tampered, pub); !errors.Is(err, ErrVerify) {
		t.Fatalf("expected ErrVerify on mutated manifest, got %v", err)
	}

	badKey := *pub
	badKey.KeyNum[0] ^= 0xff
	if _, err := VerifyFile(img, sigFile, &badKey); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("expected ErrKeyMismatch, got %v", err)
	}

	if err := os.WriteFile(img, []byte("corrupted"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(img, sigFile, pub); !errors.Is(err, ErrDigest) {
		t.Fatalf("expected ErrDigest on corrupted file, got %v", err)
	}
}
