package qemu

import (
	"fmt"
	"strings"

	"github.com/aladrin/gorgon/internal/config"
	"github.com/aladrin/gorgon/internal/iso9660"
)

// BuildLinuxSeed constructs a cloud-init NoCloudSeed for Linux GenericCloud images.
func BuildLinuxSeed(machineName string, spec config.MachineSpec, mgmtMAC, labPubKey string) iso9660.NoCloudSeed {
	return BuildNoCloudSeed("linux", machineName, spec, mgmtMAC, labPubKey)
}

// BuildNoCloudSeed constructs an OS-aware NoCloud (cidata) seed supporting both Linux cloud-init
// and FreeBSD BASIC-CLOUDINIT (/usr/libexec/nuageinit).
func BuildNoCloudSeed(osFamily, machineName string, spec config.MachineSpec, mgmtMAC, labPubKey string) iso9660.NoCloudSeed {
	if strings.EqualFold(strings.TrimSpace(osFamily), "freebsd") {
		return buildFreeBSDNuageSeed(machineName, spec, mgmtMAC, labPubKey)
	}

	sshCfg := config.SSHConfig{Username: config.DefaultSSHUser}
	if spec.SSH != nil {
		sshCfg = *spec.SSH
	}
	user := strings.TrimSpace(sshCfg.Username)
	if user == "" {
		user = config.DefaultSSHUser
	}

	keys := collectSeedSSHKeys(sshCfg, labPubKey)

	var ud strings.Builder
	ud.WriteString("#cloud-config\n")
	fmt.Fprintf(&ud, "hostname: %s\n", spec.Hostname)
	ud.WriteString("manage_etc_hosts: true\n")

	authRoot := sshCfg.AuthorizeRoot == nil || *sshCfg.AuthorizeRoot
	if authRoot || user == "root" {
		ud.WriteString("disable_root: false\n")
	}

	ud.WriteString("users:\n")
	if user != "root" {
		fmt.Fprintf(&ud, "  - name: %s\n", user)
		ud.WriteString("    sudo: ALL=(ALL) NOPASSWD:ALL\n")
		ud.WriteString("    shell: /bin/bash\n")
		ud.WriteString("    lock_passwd: true\n")
		if len(keys) > 0 {
			ud.WriteString("    ssh_authorized_keys:\n")
			for _, k := range keys {
				fmt.Fprintf(&ud, "      - %s\n", k)
			}
		}
	}
	if (authRoot || user == "root") && len(keys) > 0 {
		ud.WriteString("  - name: root\n")
		ud.WriteString("    ssh_authorized_keys:\n")
		for _, k := range keys {
			fmt.Fprintf(&ud, "      - %s\n", k)
		}
	}

	ud.WriteString("write_files:\n")
	ud.WriteString("  - path: /etc/sudoers.d/90-gorgon\n")
	ud.WriteString("    permissions: '0440'\n")
	ud.WriteString("    content: |\n")
	ud.WriteString("      Defaults !requiretty\n")
	if user != "root" {
		fmt.Fprintf(&ud, "      %s ALL=(ALL) NOPASSWD: ALL\n", user)
	}

	return iso9660.NoCloudSeed{
		InstanceID:    fmt.Sprintf("gorgon-%s-%s", spec.Hostname, machineName),
		Hostname:      spec.Hostname,
		UserData:      ud.String(),
		NetworkConfig: buildNetplanV2Config(spec, mgmtMAC, true),
	}
}

func buildFreeBSDNuageSeed(machineName string, spec config.MachineSpec, mgmtMAC, labPubKey string) iso9660.NoCloudSeed {
	sshCfg := config.SSHConfig{Username: config.DefaultSSHUser}
	if spec.SSH != nil {
		sshCfg = *spec.SSH
	}
	user := strings.TrimSpace(sshCfg.Username)
	if user == "" {
		user = config.DefaultSSHUser
	}
	keys := collectSeedSSHKeys(sshCfg, labPubKey)
	authRoot := sshCfg.AuthorizeRoot == nil || *sshCfg.AuthorizeRoot

	var ud strings.Builder
	ud.WriteString("#cloud-config\n")
	fmt.Fprintf(&ud, "hostname: %s\n", spec.Hostname)
	ud.WriteString("users:\n")
	if user != "root" {
		fmt.Fprintf(&ud, "  - name: %s\n", user)
		ud.WriteString("    groups: wheel\n")
		ud.WriteString("    shell: /bin/sh\n")
		ud.WriteString("    sudo: ALL=(ALL) NOPASSWD:ALL\n")
		ud.WriteString("    doas: permit nopass %u as root\n")
		if len(keys) > 0 {
			ud.WriteString("    ssh_authorized_keys:\n")
			for _, k := range keys {
				fmt.Fprintf(&ud, "      - %s\n", k)
			}
		}
	}
	if (authRoot || user == "root") && len(keys) > 0 {
		ud.WriteString("  - name: root\n")
		ud.WriteString("    ssh_authorized_keys:\n")
		for _, k := range keys {
			fmt.Fprintf(&ud, "      - %s\n", k)
		}
	}

	// Only write into directories guaranteed to exist during nuageinit pre_network_calls
	// (/etc/rc.conf.d, /etc/pam.d, /etc/ssh) because nuage.addfile does not call mkdir_p.
	ud.WriteString("write_files:\n")
	ud.WriteString("  - path: /etc/rc.conf.d/firstboot_freebsd_update\n")
	ud.WriteString("    permissions: '0644'\n")
	ud.WriteString("    content: |\n")
	ud.WriteString("      firstboot_freebsd_update_enable=\"NO\"\n")
	if user != "root" {
		ud.WriteString("  - path: /etc/pam.d/su\n")
		ud.WriteString("    permissions: '0644'\n")
		ud.WriteString("    content: |\n")
		ud.WriteString("      auth sufficient pam_rootok.so no_warn\n")
		ud.WriteString("      auth sufficient pam_self.so no_warn\n")
		ud.WriteString("      auth sufficient pam_group.so no_warn group=wheel root_only ruser\n")
		ud.WriteString("      auth requisite pam_group.so no_warn group=wheel root_only fail_safe ruser\n")
		ud.WriteString("      auth include system\n")
		ud.WriteString("      account include system\n")
		ud.WriteString("      session required pam_permit.so\n")
	}
	if authRoot || user == "root" {
		ud.WriteString("  - path: /etc/ssh/sshd_config\n")
		ud.WriteString("    append: true\n")
		ud.WriteString("    content: |\n")
		ud.WriteString("      PermitRootLogin prohibit-password\n")
	}

	return iso9660.NoCloudSeed{
		InstanceID:    fmt.Sprintf("gorgon-%s-%s", spec.Hostname, machineName),
		Hostname:      spec.Hostname,
		UserData:      ud.String(),
		NetworkConfig: buildNetplanV2Config(spec, mgmtMAC, false),
	}
}

func collectSeedSSHKeys(sshCfg config.SSHConfig, labPubKey string) []string {
	keys := make([]string, 0, 1+len(sshCfg.ExtraAuthorizedKeys))
	if (sshCfg.InsertKey == nil || *sshCfg.InsertKey) && strings.TrimSpace(labPubKey) != "" {
		keys = append(keys, strings.TrimSpace(labPubKey))
	}
	for _, k := range sshCfg.ExtraAuthorizedKeys {
		if t := strings.TrimSpace(k); t != "" {
			keys = append(keys, t)
		}
	}
	return keys
}

func buildNetplanV2Config(spec config.MachineSpec, mgmtMAC string, renameInterfaces bool) string {
	var nc strings.Builder
	nc.WriteString("version: 2\n")
	nc.WriteString("ethernets:\n")
	nc.WriteString("  eth0:\n")
	nc.WriteString("    match:\n")
	fmt.Fprintf(&nc, "      macaddress: %q\n", strings.ToLower(mgmtMAC))
	if renameInterfaces {
		nc.WriteString("    set-name: eth0\n")
	}
	nc.WriteString("    dhcp4: true\n")
	nc.WriteString("    dhcp6: false\n")

	for i, nic := range spec.NICs {
		ifName := fmt.Sprintf("eth%d", i+1)
		fmt.Fprintf(&nc, "  %s:\n", ifName)
		nc.WriteString("    match:\n")
		fmt.Fprintf(&nc, "      macaddress: %q\n", strings.ToLower(nic.MAC))
		if renameInterfaces {
			fmt.Fprintf(&nc, "    set-name: %s\n", ifName)
		}
		nc.WriteString("    dhcp6: false\n")
		ip := strings.TrimSpace(nic.IP)
		// Omit mtu on FreeBSD DHCP entries so nuageinit does not emit unquoted `ifconfig_vtnet1="DHCP" mtu N`.
		if nic.MTU > 0 && nic.MTU != 1500 && (renameInterfaces || ip != "dhcp") {
			fmt.Fprintf(&nc, "    mtu: %d\n", nic.MTU)
		}
		switch {
		case ip == "dhcp":
			nc.WriteString("    dhcp4: true\n")
		case ip != "":
			nc.WriteString("    dhcp4: false\n")
			nc.WriteString("    addresses:\n")
			fmt.Fprintf(&nc, "      - %s\n", ip)
			if gw := strings.TrimSpace(nic.Gateway); gw != "" {
				if renameInterfaces {
					nc.WriteString("    routes:\n")
					nc.WriteString("      - to: default\n")
					fmt.Fprintf(&nc, "        via: %s\n", gw)
				} else {
					fmt.Fprintf(&nc, "    gateway4: %s\n", gw)
				}
			}
			if len(nic.DNS) > 0 {
				nc.WriteString("    nameservers:\n")
				nc.WriteString("      addresses:\n")
				for _, d := range nic.DNS {
					fmt.Fprintf(&nc, "        - %s\n", d)
				}
			}
		default:
			nc.WriteString("    dhcp4: false\n")
		}
	}
	return nc.String()
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// BuildOpenBSDNetworkScript generates an idempotent shell snippet to configure hostname.vioN interfaces on OpenBSD guests.
func BuildOpenBSDNetworkScript(spec config.MachineSpec) string {
	var lines []string
	lines = append(lines, "set -eu")
	lines = append(lines, fmt.Sprintf("printf '%%s\\n' %s > /etc/myname", shellSingleQuote(spec.Hostname)))
	lines = append(lines, fmt.Sprintf("hostname %s", shellSingleQuote(spec.Hostname)))

	for i, nic := range spec.NICs {
		iface := fmt.Sprintf("vio%d", i+1)
		var cfgLines []string
		if nic.MTU > 0 && nic.MTU != 1500 {
			cfgLines = append(cfgLines, fmt.Sprintf("mtu %d", nic.MTU))
		}
		ip := strings.TrimSpace(nic.IP)
		switch {
		case ip == "dhcp":
			cfgLines = append(cfgLines, "inet autoconf")
		case ip != "":
			cfgLines = append(cfgLines, "inet "+ip)
			cfgLines = append(cfgLines, "up")
		default:
			cfgLines = append(cfgLines, "up")
		}

		quotedArgs := make([]string, 0, len(cfgLines))
		for _, cl := range cfgLines {
			quotedArgs = append(quotedArgs, shellSingleQuote(cl))
		}
		lines = append(lines, fmt.Sprintf("printf '%%s\\n' %s > /etc/hostname.%s", strings.Join(quotedArgs, " "), iface))
		lines = append(lines, fmt.Sprintf("chmod 0640 /etc/hostname.%s", iface))
		lines = append(lines, fmt.Sprintf("sh /etc/netstart %s >/dev/null", iface))
	}
	return strings.Join(lines, "\n")
}
