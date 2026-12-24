package provision

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aladrin/gorgon/internal/config"
)

const guestSystemPath = `PATH="$PATH:/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin:/usr/pkg/sbin:/usr/pkg/bin:/usr/gnu/bin:/opt/ooce/bin"; export PATH; `

// Target holds resolved SSH connection parameters for a running guest.
type Target struct {
	MachineName   string
	Host          string
	Port          int
	User          string
	KeyPath       string
	BootstrapKeys []string
	DesiredPubKey string
	AuthorizeRoot bool
	ForwardAgent  bool
	SSHBin        string
	RsyncBin      string
}

func (t Target) sshBinary() string {
	if strings.TrimSpace(t.SSHBin) != "" {
		return t.SSHBin
	}
	return "ssh"
}

func (t Target) rsyncBinary() string {
	if strings.TrimSpace(t.RsyncBin) != "" {
		return t.RsyncBin
	}
	return "rsync"
}

// BaseSSHArgs constructs non-interactive OpenSSH client flags for Target.
func (t Target) BaseSSHArgs(batchMode bool) []string {
	return t.sshArgsWithKey(t.KeyPath, batchMode)
}

func (t Target) sshArgsWithKey(keyPath string, batchMode bool) []string {
	host := strings.TrimSpace(t.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := t.Port
	if port <= 0 {
		port = 22
	}
	user := strings.TrimSpace(t.User)
	if user == "" {
		user = config.DefaultSSHUser
	}

	args := []string{
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "IdentitiesOnly=yes",
		"-o", "LogLevel=ERROR",
		"-p", fmt.Sprintf("%d", port),
	}
	if batchMode {
		args = append(args, "-o", "BatchMode=yes")
	}
	if t.ForwardAgent {
		args = append(args, "-o", "ForwardAgent=yes")
	}
	if strings.TrimSpace(keyPath) != "" {
		args = append(args, "-i", keyPath)
	}
	args = append(args, fmt.Sprintf("%s@%s", user, host))
	return args
}

// FormatSSHConfig renders an OpenSSH `ssh-config` stanza usable with `ssh -F` and `scp -F`.
func FormatSSHConfig(alias string, t Target) string {
	host := strings.TrimSpace(t.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := t.Port
	if port <= 0 {
		port = 22
	}
	user := strings.TrimSpace(t.User)
	if user == "" {
		user = config.DefaultSSHUser
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Host %s\n", alias)
	fmt.Fprintf(&b, "  HostName %s\n", host)
	fmt.Fprintf(&b, "  User %s\n", user)
	fmt.Fprintf(&b, "  Port %d\n", port)
	b.WriteString("  UserKnownHostsFile /dev/null\n")
	b.WriteString("  StrictHostKeyChecking no\n")
	b.WriteString("  PasswordAuthentication no\n")
	if strings.TrimSpace(t.KeyPath) != "" {
		fmt.Fprintf(&b, "  IdentityFile %s\n", t.KeyPath)
	}
	b.WriteString("  IdentitiesOnly yes\n")
	b.WriteString("  LogLevel FATAL\n")
	if t.ForwardAgent {
		b.WriteString("  ForwardAgent yes\n")
	}
	return b.String()
}

// WaitForSSH polls TCP + OpenSSH public-key login until the guest becomes reachable or ctx expires.
// When Target.BootstrapKeys are supplied (e.g. for imported Vagrant boxes), WaitForSSH automatically falls back
// to the bootstrap key and installs Target.DesiredPubKey into authorized_keys on first contact.
func WaitForSSH(ctx context.Context, t Target) error {
	host := t.Host
	if host == "" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", t.Port))
	var lastErr error

	for {
		dialer := net.Dialer{Timeout: 2 * time.Second}
		if conn, err := dialer.DialContext(ctx, "tcp", addr); err == nil {
			_ = conn.Close()
			probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			cmd := exec.CommandContext(probeCtx, t.sshBinary(), append(t.BaseSSHArgs(true), "true")...)
			out, sErr := cmd.CombinedOutput()
			cancel()
			if sErr == nil {
				return nil
			}
			lastErr = fmt.Errorf("%w (%s)", sErr, strings.TrimSpace(string(out)))

			if strings.TrimSpace(t.DesiredPubKey) != "" && len(t.BootstrapKeys) > 0 {
				for _, bKey := range t.BootstrapKeys {
					if bKey == "" || bKey == t.KeyPath {
						continue
					}
					if rErr := rotateBootstrapKey(ctx, t, bKey); rErr == nil {
						return nil
					}
				}
			}
		} else {
			lastErr = err
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("provision: SSH not ready on %s (%s): %w (last=%v)", t.MachineName, addr, ctx.Err(), lastErr)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func rotateBootstrapKey(ctx context.Context, t Target, bootstrapKey string) error {
	pub := strings.TrimSpace(t.DesiredPubKey)
	if pub == "" {
		return errors.New("empty desired public key")
	}
	userInstall := fmt.Sprintf(
		"umask 077 && mkdir -p \"$HOME/.ssh\" && (grep -q -F %s \"$HOME/.ssh/authorized_keys\" 2>/dev/null || printf '%%s\\n' %s >> \"$HOME/.ssh/authorized_keys\") && chmod 0600 \"$HOME/.ssh/authorized_keys\"",
		shellQuote(pub), shellQuote(pub),
	)
	script := userInstall
	if t.AuthorizeRoot && t.User != "root" {
		rootInstall := fmt.Sprintf(
			"umask 077 && mkdir -p /root/.ssh && (grep -q -F %s /root/.ssh/authorized_keys 2>/dev/null || printf '%%s\\n' %s >> /root/.ssh/authorized_keys) && chmod 0600 /root/.ssh/authorized_keys",
			shellQuote(pub), shellQuote(pub),
		)
		script = userInstall + " && (" + wrapPrivilege(t.User, true, rootInstall) + " || true)"
	}

	rCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(rCtx, t.sshBinary(), append(t.sshArgsWithKey(bootstrapKey, true), script)...)
	if err := cmd.Run(); err != nil {
		return err
	}

	vCtx, vCancel := context.WithTimeout(ctx, 5*time.Second)
	defer vCancel()
	verify := exec.CommandContext(vCtx, t.sshBinary(), append(t.BaseSSHArgs(true), "true")...)
	return verify.Run()
}

// Options controls filtering and logging during `gorgon up` or `gorgon provision`.
type Options struct {
	ProjectDir    string
	ProvisionWith []string
	IsExplicitRun bool // true for `gorgon provision` or `gorgon up --provision`
	AlreadyRan    bool // true when `.gorgon/machines/<vm>/action_provision` exists
	Stdout        io.Writer
	Stderr        io.Writer
	Logf          func(format string, args ...any)
}

// Run executes matching file and shell provisioners sequentially against target.
func Run(ctx context.Context, target Target, specs []config.ProvisionSpec, opts Options) error {
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}

	filterSet := make(map[string]bool, len(opts.ProvisionWith))
	for _, f := range opts.ProvisionWith {
		for _, part := range strings.Split(f, ",") {
			if s := strings.TrimSpace(part); s != "" {
				filterSet[s] = true
			}
		}
	}

	for _, p := range specs {
		if len(filterSet) > 0 {
			if !filterSet[p.Name] && !filterSet[p.Type] {
				continue
			}
		} else {
			switch p.Run {
			case "never":
				continue
			case "once":
				if opts.AlreadyRan && !opts.IsExplicitRun {
					continue
				}
			case "always":
			}
		}

		opts.Logf("==> %s: Running provisioner: %s (%s)...", target.MachineName, p.Name, p.Type)
		switch p.Type {
		case "file":
			if err := RunFile(ctx, target, opts.ProjectDir, p); err != nil {
				return err
			}
		case "shell":
			if err := RunShell(ctx, target, opts.ProjectDir, p, opts.Stdout, opts.Stderr); err != nil {
				return err
			}
		default:
			return fmt.Errorf("provision: unsupported provisioner type %q", p.Type)
		}
	}
	return nil
}

// RunFile streams one or more host files/directories over a single pure-Go POSIX tar-over-SSH pipe.
func RunFile(ctx context.Context, target Target, projectDir string, p config.ProvisionSpec) error {
	srcs := p.AllSources()
	if len(srcs) == 0 {
		return errors.New("provision/file: empty sources")
	}
	dest := strings.TrimSpace(p.Destination)
	if dest == "" {
		return errors.New("provision/file: empty destination")
	}

	priv := p.Privileged != nil && *p.Privileged
	singleFileRename := false
	remoteDir := dest
	remoteSingleBase := ""

	if len(srcs) == 1 && len(p.Sources) == 0 && !strings.HasSuffix(dest, "/") {
		hostSrc := resolvePath(projectDir, srcs[0])
		st, err := os.Stat(hostSrc)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			singleFileRename = true
			remoteDir = path.Dir(dest)
			remoteSingleBase = path.Base(dest)
		}
	}

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for _, rel := range srcs {
		hostPath := resolvePath(projectDir, rel)
		archivePrefix := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(rel), "/"))
		if filepath.IsAbs(rel) {
			archivePrefix = filepath.Base(rel)
		}
		if singleFileRename {
			archivePrefix = remoteSingleBase
		}
		if err := appendPathToTar(tw, hostPath, archivePrefix); err != nil {
			_ = tw.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}

	extractCmd := fmt.Sprintf("mkdir -p %s && tar -xf - -C %s", shellQuote(remoteDir), shellQuote(remoteDir))
	remoteCmd := wrapPrivilege(target.User, priv, extractCmd)

	cmd := exec.CommandContext(ctx, target.sshBinary(), append(target.BaseSSHArgs(true), remoteCmd)...)
	cmd.Stdin = &tarBuf
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("provision/file (%s -> %s): %w (%s)", p.Name, dest, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RunShell executes an inline command or uploaded host script on target, escalating via sudo, doas, pfexec, or base PAM su when privileged.
func RunShell(ctx context.Context, target Target, projectDir string, p config.ProvisionSpec, stdout, stderr io.Writer) error {
	var scriptBody []byte
	if strings.TrimSpace(p.Inline) != "" {
		scriptBody = []byte("#!/bin/sh\nset -e\n" + p.Inline + "\n")
	} else {
		hostScript := resolvePath(projectDir, p.Path)
		var err error
		scriptBody, err = os.ReadFile(hostScript)
		if err != nil {
			return err
		}
	}

	remoteTmp := fmt.Sprintf("/tmp/gorgon-prov-%d-%d.sh", os.Getpid(), time.Now().UnixNano())
	var envExports strings.Builder
	if len(p.Env) > 0 {
		keys := make([]string, 0, len(p.Env))
		for k := range p.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&envExports, "export %s=%s\n", k, shellQuote(p.Env[k]))
		}
	}

	var argStr strings.Builder
	for _, a := range p.Args {
		argStr.WriteByte(' ')
		argStr.WriteString(shellQuote(a))
	}

	priv := p.Privileged != nil && *p.Privileged
	execLine := fmt.Sprintf("%s/bin/sh %s%s", envExports.String(), shellQuote(remoteTmp), argStr.String())
	if bytes.HasPrefix(scriptBody, []byte("#!")) {
		execLine = fmt.Sprintf("%s%s%s", envExports.String(), shellQuote(remoteTmp), argStr.String())
	}
	wrappedExec := wrapPrivilege(target.User, priv, execLine)

	fullRemote := fmt.Sprintf(
		"cat > %s && chmod 0755 %s && trap 'rm -f %s' EXIT INT TERM && %s",
		shellQuote(remoteTmp),
		shellQuote(remoteTmp),
		shellQuote(remoteTmp),
		wrappedExec,
	)

	cmd := exec.CommandContext(ctx, target.sshBinary(), append(target.BaseSSHArgs(true), fullRemote)...)
	cmd.Stdin = bytes.NewReader(scriptBody)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("provision/shell (%s): %w", p.Name, err)
	}
	return nil
}

// SyncRsyncFolders synchronizes enabled `type: rsync` folders from projectDir to target.
func SyncRsyncFolders(ctx context.Context, target Target, projectDir string, folders []config.SyncedFolder, logf func(string, ...any)) error {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	user := strings.TrimSpace(target.User)
	if user == "" {
		user = config.DefaultSSHUser
	}
	for _, sf := range folders {
		if sf.Disabled || sf.Type != "rsync" {
			continue
		}
		src := resolvePath(projectDir, sf.Source)
		if !strings.HasSuffix(src, "/") {
			src += "/"
		}
		logf("==> %s: Rsyncing folder: %s => %s...", target.MachineName, sf.Source, sf.Destination)

		mkdirCmd := wrapPrivilege(user, true, fmt.Sprintf("mkdir -p %s && chown %s %s",
			shellQuote(sf.Destination), shellQuote(user), shellQuote(sf.Destination)))
		prep := exec.CommandContext(ctx, target.sshBinary(), append(target.BaseSSHArgs(true), mkdirCmd)...)
		if out, err := prep.CombinedOutput(); err != nil {
			return fmt.Errorf("provision/rsync mkdir %s: %w (%s)", sf.Destination, err, strings.TrimSpace(string(out)))
		}

		sshTransport := buildRsyncRSH(target)
		host := target.Host
		if host == "" {
			host = "127.0.0.1"
		}
		args := []string{
			"-az",
			"--delete",
			"--exclude", ".git/",
			"--exclude", ".gorgon/",
			"-e", sshTransport,
			src,
			fmt.Sprintf("%s@%s:%s", user, host, sf.Destination),
		}
		cmd := exec.CommandContext(ctx, target.rsyncBinary(), args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("provision/rsync (%s -> %s): %w (%s)", sf.Source, sf.Destination, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func wrapPrivilege(sshUser string, privileged bool, inner string) string {
	if !privileged || sshUser == "root" {
		return inner
	}
	q := shellQuote(inner)
	return fmt.Sprintf(
		"%sif command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then sudo -n sh -c %s; elif command -v doas >/dev/null 2>&1 && doas -n true >/dev/null 2>&1; then doas -n sh -c %s; elif su -m root -c true </dev/null >/dev/null 2>&1; then su -m root -c %s; elif su root -c true </dev/null >/dev/null 2>&1; then su root -c %s; elif command -v sudo >/dev/null 2>&1; then sudo -n sh -c %s; elif command -v doas >/dev/null 2>&1; then doas -n sh -c %s; elif command -v pfexec >/dev/null 2>&1; then pfexec sh -c %s; else sh -c %s; fi",
		guestSystemPath, q, q, q, q, q, q, q, q,
	)
}

func buildRsyncRSH(t Target) string {
	port := t.Port
	if port <= 0 {
		port = 22
	}
	parts := []string{
		shellQuote(t.sshBinary()),
		"-p", fmt.Sprintf("%d", port),
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "LogLevel=ERROR",
	}
	if strings.TrimSpace(t.KeyPath) != "" {
		parts = append(parts, "-i", shellQuote(t.KeyPath))
	}
	return strings.Join(parts, " ")
}

func appendPathToTar(tw *tar.Writer, hostPath, archivePrefix string) error {
	info, err := os.Lstat(hostPath)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return writeSingleTarEntry(tw, hostPath, archivePrefix, info)
	}
	return filepath.WalkDir(hostPath, func(cur string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Name() == ".git" || d.Name() == ".gorgon" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(hostPath, cur)
		if err != nil {
			return err
		}
		name := archivePrefix
		if rel != "." {
			name = path.Join(archivePrefix, filepath.ToSlash(rel))
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		return writeSingleTarEntry(tw, cur, name, fi)
	})
}

func writeSingleTarEntry(tw *tar.Writer, hostPath, archiveName string, fi os.FileInfo) error {
	var linkTarget string
	if fi.Mode()&os.ModeSymlink != 0 {
		var err error
		linkTarget, err = os.Readlink(hostPath)
		if err != nil {
			return err
		}
	}
	hdr, err := tar.FileInfoHeader(fi, linkTarget)
	if err != nil {
		return err
	}
	hdr.Name = strings.TrimPrefix(filepath.ToSlash(archiveName), "/")
	hdr.Format = tar.FormatUnknown
	if fi.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
		hdr.Name += "/"
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(hostPath)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(tw, f)
	return err
}

func resolvePath(projectDir, p string) string {
	if filepath.IsAbs(p) || projectDir == "" {
		return p
	}
	return filepath.Join(projectDir, p)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
