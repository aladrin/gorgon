package signify

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const untrustedPrefix = "untrusted comment: "

var (
	ErrFormat      = errors.New("signify: malformed OpenBSD signify payload")
	ErrKeyMismatch = errors.New("signify: signature keynum does not match public key")
	ErrVerify      = errors.New("signify: Ed25519 signature verification failed")
	ErrDigest      = errors.New("signify: file SHA-256 digest mismatch")

	bsdSHA256Re = regexp.MustCompile(`^SHA256\s+\(([^)]+)\)\s*=\s*([0-9a-fA-F]{64})$`)
)

// PublicKey represents an OpenBSD signify(1) 42-byte Ed25519 public key.
type PublicKey struct {
	Comment   string
	KeyNum    [8]byte
	PublicKey ed25519.PublicKey
}

// ParsePublicKey decodes an OpenBSD signify `.pub` file.
func ParsePublicKey(raw []byte) (*PublicKey, error) {
	comment, b64Line, _, err := splitHeader(raw, false)
	if err != nil {
		return nil, err
	}
	decoded, err := base64.StdEncoding.DecodeString(b64Line)
	if err != nil {
		return nil, fmt.Errorf("%w: base64 public key: %v", ErrFormat, err)
	}
	if len(decoded) != 2+8+ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: expected 42-byte public key, got %d", ErrFormat, len(decoded))
	}
	if decoded[0] != 'E' || decoded[1] != 'd' {
		return nil, fmt.Errorf("%w: unsupported algorithm %q", ErrFormat, string(decoded[:2]))
	}
	var kn [8]byte
	copy(kn[:], decoded[2:10])
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, decoded[10:42])
	return &PublicKey{Comment: comment, KeyNum: kn, PublicKey: pub}, nil
}

// LoadPublicKeyFile reads and parses a signify `.pub` file from disk.
func LoadPublicKeyFile(path string) (*PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(raw)
}

// FormatPublicKey encodes an OpenBSD signify `.pub` file.
func FormatPublicKey(comment string, keyNum [8]byte, pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 public key size %d", ErrFormat, len(pub))
	}
	var raw [42]byte
	raw[0], raw[1] = 'E', 'd'
	copy(raw[2:10], keyNum[:])
	copy(raw[10:42], pub)
	if strings.TrimSpace(comment) == "" {
		comment = "signify public key"
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%s%s\n%s\n", untrustedPrefix, comment, base64.StdEncoding.EncodeToString(raw[:]))
	return out.Bytes(), nil
}

// SignEmbedded generates an OpenBSD `signify -S -e` embedded signature file (`SHA256.sig`).
func SignEmbedded(comment string, keyNum [8]byte, priv ed25519.PrivateKey, msg []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 private key size %d", ErrFormat, len(priv))
	}
	sig := ed25519.Sign(priv, msg)
	var raw [74]byte
	raw[0], raw[1] = 'E', 'd'
	copy(raw[2:10], keyNum[:])
	copy(raw[10:74], sig)
	if strings.TrimSpace(comment) == "" {
		comment = "verify with signify public key"
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%s%s\n%s\n", untrustedPrefix, comment, base64.StdEncoding.EncodeToString(raw[:]))
	out.Write(msg)
	return out.Bytes(), nil
}

// VerifyEmbedded verifies an OpenBSD `SHA256.sig` payload against pub and returns the authenticated message.
func VerifyEmbedded(sigFile []byte, pub *PublicKey) ([]byte, error) {
	if pub == nil || len(pub.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: nil or invalid public key", ErrFormat)
	}
	_, b64Sig, msg, err := splitHeader(sigFile, true)
	if err != nil {
		return nil, err
	}
	decoded, err := base64.StdEncoding.DecodeString(b64Sig)
	if err != nil {
		return nil, fmt.Errorf("%w: base64 signature: %v", ErrFormat, err)
	}
	if len(decoded) != 2+8+ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: expected 74-byte signature, got %d", ErrFormat, len(decoded))
	}
	if decoded[0] != 'E' || decoded[1] != 'd' {
		return nil, fmt.Errorf("%w: unsupported algorithm %q", ErrFormat, string(decoded[:2]))
	}
	if subtle.ConstantTimeCompare(decoded[2:10], pub.KeyNum[:]) != 1 {
		return nil, fmt.Errorf("%w: sig=%x pub=%x", ErrKeyMismatch, decoded[2:10], pub.KeyNum[:])
	}
	if !ed25519.Verify(pub.PublicKey, msg, decoded[10:74]) {
		return nil, ErrVerify
	}
	return msg, nil
}

// ParseBSDChecksums parses `SHA256 (filename) = hex` entries from a verified manifest.
func ParseBSDChecksums(manifest []byte) (map[string]string, error) {
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(manifest))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		m := bsdSHA256Re.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("%w: line %d: invalid SHA256 entry %q", ErrFormat, lineNo, line)
		}
		name := m[1]
		if name == "" || strings.Contains(name, "/") || strings.Contains(name, "\\") || name == "." || name == ".." {
			return nil, fmt.Errorf("%w: line %d: unsafe filename %q", ErrFormat, lineNo, name)
		}
		out[name] = strings.ToLower(m[2])
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty SHA256 manifest", ErrFormat)
	}
	return out, nil
}

// VerifyFile authenticates `SHA256.sig` using pub and verifies filePath's streamed SHA-256 digest
// using filepath.Base(filePath) as the signed manifest filename.
func VerifyFile(filePath string, sigBytes []byte, pub *PublicKey) (string, error) {
	return VerifyFileNamed(filePath, filepath.Base(filePath), sigBytes, pub)
}

// VerifyFileNamed authenticates `SHA256.sig` using pub and verifies filePath's streamed SHA-256 digest
// against manifestName (allowing temporary `.part` files to be verified prior to atomic rename).
func VerifyFileNamed(filePath, manifestName string, sigBytes []byte, pub *PublicKey) (string, error) {
	msg, err := VerifyEmbedded(sigBytes, pub)
	if err != nil {
		return "", err
	}
	sums, err := ParseBSDChecksums(msg)
	if err != nil {
		return "", err
	}
	base := filepath.Base(strings.TrimSpace(manifestName))
	wantHex, ok := sums[base]
	if !ok {
		return "", fmt.Errorf("%w: %q missing from signed SHA256 manifest", ErrDigest, base)
	}
	gotHex, err := FileSHA256(filePath)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return "", fmt.Errorf("%w: %s: got %s, want %s", ErrDigest, base, gotHex, wantHex)
	}
	return gotHex, nil
}

// FileSHA256 computes the lowercase hex SHA-256 digest of filePath via streaming I/O.
func FileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func splitHeader(raw []byte, wantEmbedded bool) (comment, b64Line string, rest []byte, err error) {
	nl1 := bytes.IndexByte(raw, '\n')
	if nl1 < 0 {
		return "", "", nil, fmt.Errorf("%w: missing header newline", ErrFormat)
	}
	line1 := strings.TrimSuffix(string(raw[:nl1]), "\r")
	if !strings.HasPrefix(line1, untrustedPrefix) {
		return "", "", nil, fmt.Errorf("%w: missing %q prefix", ErrFormat, untrustedPrefix)
	}
	comment = strings.TrimPrefix(line1, untrustedPrefix)

	after1 := raw[nl1+1:]
	nl2 := bytes.IndexByte(after1, '\n')
	if nl2 < 0 {
		if wantEmbedded {
			return "", "", nil, fmt.Errorf("%w: missing embedded message", ErrFormat)
		}
		b64Line = strings.TrimSpace(string(after1))
		if b64Line == "" {
			return "", "", nil, fmt.Errorf("%w: empty base64 payload", ErrFormat)
		}
		return comment, b64Line, nil, nil
	}
	b64Line = strings.TrimSpace(string(after1[:nl2]))
	if b64Line == "" {
		return "", "", nil, fmt.Errorf("%w: empty base64 payload", ErrFormat)
	}
	rest = after1[nl2+1:]
	if wantEmbedded && len(rest) == 0 {
		return "", "", nil, fmt.Errorf("%w: empty embedded message", ErrFormat)
	}
	return comment, b64Line, rest, nil
}
