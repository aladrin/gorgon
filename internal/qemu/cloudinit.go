package qemu

import (
	"fmt"
	"strings"

	"github.com/aladrin/gorgon/internal/config"
	"github.com/aladrin/gorgon/internal/iso9660"
)

// BuildLinuxSeed constructs a cloud-init NoCloudSeed configuring hostname, SSH keys, passwordless sudo,
// and deterministic MAC-matched NIC addresses/MTUs across management eth0 and L2 switch NICs.
func BuildLinuxSeed(machineName string, spec config.MachineSpec, mgmtMAC, labPubKey string) iso9660.NoCloudSeed {
	sshCfg := config.SSHConfig{Username: "vagrant"}
	if spec.SSH != nil {
		sshCfg = *spec.SSH
	}
	user := strings.TrimSpace(sshCfg.Username)
	if user == "" {
		user = "vagrant"
	}

	keys := make([]string, 0, 1+len(sshCfg.ExtraAuthorizedKeys))
	if (sshCfg.InsertKey == nil || *sshCfg.InsertKey) && strings.TrimSpace(labPubKey) != "" {
		keys = append(keys, strings.TrimSpace(labPubKey))
	}
	for _, k := range sshCfg.ExtraAuthorizedKeys {
		if t := strings.TrimSpace(k); t != "" {
			keys = append(keys, t)
		}
	}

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

	var nc strings.Builder
	nc.WriteString("version: 2\n")
	nc.WriteString("ethernets:\n")
	nc.WriteString("  eth0:\n")
	nc.WriteString("    match:\n")
	fmt.Fprintf(&nc, "      macaddress: %q\n", strings.ToLower(mgmtMAC))
	nc.WriteString("    set-name: eth0\n")
	nc.WriteString("    dhcp4: true\n")
	nc.WriteString("    dhcp6: false\n")

	for i, nic := range spec.NICs {
		ifName := fmt.Sprintf("eth%d", i+1)
		fmt.Fprintf(&nc, "  %s:\n", ifName)
		nc.WriteString("    match:\n")
		fmt.Fprintf(&nc, "      macaddress: %q\n", strings.ToLower(nic.MAC))
		fmt.Fprintf(&nc, "    set-name: %s\n", ifName)
		nc.WriteString("    dhcp6: false\n")
		if nic.MTU > 0 && nic.MTU != 1500 {
			fmt.Fprintf(&nc, "    mtu: %d\n", nic.MTU)
		}
		ip := strings.TrimSpace(nic.IP)
		switch {
		case ip == "dhcp":
			nc.WriteString("    dhcp4: true\n")
		case ip != "":
			nc.WriteString("    dhcp4: false\n")
			nc.WriteString("    addresses:\n")
			fmt.Fprintf(&nc, "      - %s\n", ip)
			if gw := strings.TrimSpace(nic.Gateway); gw != "" {
				nc.WriteString("    routes:\n")
				nc.WriteString("      - to: default\n")
				fmt.Fprintf(&nc, "        via: %s\n", gw)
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

	return iso9660.NoCloudSeed{
		InstanceID:    fmt.Sprintf("gorgon-%s-%s", spec.Hostname, machineName),
		Hostname:      spec.Hostname,
		UserData:      ud.String(),
		NetworkConfig: nc.String(),
	}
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
