package qemu

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/aladrin/gorgon/internal/config"
)

// NeedsSeedISO reports whether a machine should attach a NoCloud cidata.iso block device.
// Imported Vagrant boxes, OpenBSD, and Plan 9 skip cidata.iso so guest block-device numbering
// (/dev/vbd0, /dev/sd1, c2t0d0, /dev/sdG0) is never shifted by an extra VirtIO seed drive.
func NeedsSeedISO(osFamily string, vagrantBox bool) bool {
	if vagrantBox {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(osFamily)) {
	case "openbsd", "plan9":
		return false
	default:
		return true
	}
}

// NeedsPostBootGuestNet reports whether Driver.Up should configure guest hostname and L2 NICs over SSH after boot.
// Non-systemd Linux guests (such as Devuan sysvinit/openrc/runit boxes) do not run cloud-init + systemd-networkd/netplan,
// so their secondary L2 switch NICs and /etc/network/interfaces.d persistence are configured over SSH post-boot.
func NeedsPostBootGuestNet(osFamily string, vagrantBox bool, boxName, initSystem string, spec config.MachineSpec) bool {
	fam := strings.ToLower(strings.TrimSpace(osFamily))
	if fam == "plan9" {
		return false
	}
	if fam == "openbsd" {
		return len(spec.NICs) > 0 || vagrantBox
	}
	if vagrantBox {
		return true
	}
	initSys := strings.ToLower(strings.TrimSpace(initSystem))
	lowerBox := strings.ToLower(strings.TrimSpace(boxName))
	if (initSys != "" && initSys != "systemd") || strings.Contains(lowerBox, "devuan") || strings.Contains(lowerBox, "excalibur") {
		return true
	}
	switch fam {
	case "freebsd", "dragonfly", "netbsd", "illumos", "solaris":
		return len(spec.NICs) > 0
	default:
		return false
	}
}

// BuildGuestNetworkScript builds an idempotent POSIX /bin/sh snippet that configures the guest hostname
// and MAC-matched L2 switch interfaces across BSD, illumos, Solaris, non-systemd Linux, and imported Vagrant guests.
func BuildGuestNetworkScript(osFamily string, spec config.MachineSpec) string {
	fam := strings.ToLower(strings.TrimSpace(osFamily))
	if fam == "openbsd" {
		return BuildOpenBSDNetworkScript(spec)
	}
	switch fam {
	case "freebsd", "dragonfly":
		return buildFreeBSDDragonFlyNetScript(fam, spec)
	case "netbsd":
		return buildNetBSDNetScript(spec)
	case "illumos", "solaris":
		return buildSolarisIllumosNetScript(spec)
	default:
		return buildLinuxSSHNetScript(spec)
	}
}

func buildFreeBSDDragonFlyNetScript(fam string, spec config.MachineSpec) string {
	qHost := shellSingleQuote(spec.Hostname)
	var lines []string
	lines = append(lines, "set -eu")
	lines = append(lines, `PATH="/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"; export PATH`)
	lines = append(lines, fmt.Sprintf("hostname %s", qHost))
	if fam == "freebsd" {
		lines = append(lines, fmt.Sprintf("sysrc -q hostname=%s >/dev/null 2>&1 || true", qHost))
	}

	if len(spec.NICs) > 0 {
		lines = append(lines, `find_nic() {
  want="$1"
  for dev in $(ifconfig -l); do
    got=$(ifconfig "$dev" 2>/dev/null | awk 'tolower($1) == "ether" { print tolower($2); exit }')
    if [ "$got" = "$want" ]; then
      printf '%s' "$dev"
      return 0
    fi
  done
  return 1
}`)
	}

	for i, nic := range spec.NICs {
		mac := strings.ToLower(strings.TrimSpace(nic.MAC))
		fallback := fmt.Sprintf("vtnet%d", i+1)
		lines = append(lines, fmt.Sprintf("iface=$(find_nic %s || printf '%%s' %s)", shellSingleQuote(mac), shellSingleQuote(fallback)))
		if nic.MTU > 0 && nic.MTU != 1500 {
			lines = append(lines, fmt.Sprintf("ifconfig \"$iface\" mtu %d", nic.MTU))
		}
		ip := strings.TrimSpace(nic.IP)
		switch {
		case ip == "dhcp":
			lines = append(lines, "dhclient \"$iface\" >/dev/null 2>&1 || true")
		case ip != "":
			lines = append(lines, fmt.Sprintf("ifconfig \"$iface\" inet %s up", shellSingleQuote(ip)))
			if fam == "freebsd" {
				rcVal := "inet " + ip
				if nic.MTU > 0 && nic.MTU != 1500 {
					rcVal = fmt.Sprintf("inet %s mtu %d", ip, nic.MTU)
				}
				lines = append(lines, fmt.Sprintf("sysrc -q \"ifconfig_${iface}=%s\" >/dev/null 2>&1 || true", rcVal))
			}
		default:
			lines = append(lines, "ifconfig \"$iface\" up")
		}
	}
	return strings.Join(lines, "\n")
}

func buildNetBSDNetScript(spec config.MachineSpec) string {
	qHost := shellSingleQuote(spec.Hostname)
	var lines []string
	lines = append(lines, "set -eu")
	lines = append(lines, `PATH="/sbin:/bin:/usr/sbin:/usr/bin:/usr/pkg/sbin:/usr/pkg/bin"; export PATH`)
	lines = append(lines, fmt.Sprintf("printf '%%s\\n' %s > /etc/myname", qHost))
	lines = append(lines, fmt.Sprintf("hostname %s", qHost))

	if len(spec.NICs) > 0 {
		lines = append(lines, `find_nic() {
  want="$1"
  for dev in $(ifconfig -l); do
    got=$(ifconfig "$dev" 2>/dev/null | awk 'tolower($1) == "address:" || tolower($1) == "ether" { print tolower($2); exit }')
    if [ "$got" = "$want" ]; then
      printf '%s' "$dev"
      return 0
    fi
  done
  return 1
}`)
	}

	for i, nic := range spec.NICs {
		mac := strings.ToLower(strings.TrimSpace(nic.MAC))
		fallback := fmt.Sprintf("vioif%d", i+1)
		lines = append(lines, fmt.Sprintf("iface=$(find_nic %s || printf '%%s' %s)", shellSingleQuote(mac), shellSingleQuote(fallback)))
		var cfg []string
		cfg = append(cfg, "up")
		if nic.MTU > 0 && nic.MTU != 1500 {
			lines = append(lines, fmt.Sprintf("ifconfig \"$iface\" mtu %d", nic.MTU))
			cfg = append(cfg, fmt.Sprintf("mtu %d", nic.MTU))
		}
		ip := strings.TrimSpace(nic.IP)
		switch {
		case ip == "dhcp":
			lines = append(lines, "dhcpcd -n \"$iface\" >/dev/null 2>&1 || dhclient \"$iface\" >/dev/null 2>&1 || true")
		case ip != "":
			lines = append(lines, fmt.Sprintf("ifconfig \"$iface\" inet %s up", shellSingleQuote(ip)))
			cfg = append(cfg, "inet "+ip)
		default:
			lines = append(lines, "ifconfig \"$iface\" up")
		}
		quoted := make([]string, 0, len(cfg))
		for _, c := range cfg {
			quoted = append(quoted, shellSingleQuote(c))
		}
		lines = append(lines, fmt.Sprintf("printf '%%s\\n' %s > \"/etc/ifconfig.${iface}\"", strings.Join(quoted, " ")))
	}
	return strings.Join(lines, "\n")
}

func buildSolarisIllumosNetScript(spec config.MachineSpec) string {
	qHost := shellSingleQuote(spec.Hostname)
	var lines []string
	lines = append(lines, "set -eu")
	// Prepend /usr/xpg4/bin and /usr/gnu/bin so POSIX awk (not legacy /usr/bin/oawk) runs find_nic.
	lines = append(lines, `PATH="/usr/xpg4/bin:/usr/gnu/bin:/sbin:/usr/sbin:/bin:/usr/bin"; export PATH`)
	lines = append(lines, fmt.Sprintf("printf '%%s\\n' %s > /etc/nodename", qHost))
	lines = append(lines, fmt.Sprintf("hostname %s || true", qHost))

	if len(spec.NICs) > 0 {
		lines = append(lines, `find_nic() {
  want="$1"
  dladm show-phys -m -p -o LINK,ADDRESS 2>/dev/null | awk -F: -v w="$want" '
    NF >= 7 {
      link = $1
      gsub(/\\/, "", link)
      mac = ""
      for (i = 2; i <= 7; i++) {
        oct = $i
        gsub(/\\/, "", oct)
        oct = tolower(oct)
        if (length(oct) == 1) oct = "0" oct
        mac = (i == 2) ? oct : mac ":" oct
      }
      if (mac == w) { print link; exit }
    }'
}`)
	}

	for i, nic := range spec.NICs {
		mac := strings.ToLower(strings.TrimSpace(nic.MAC))
		idx := i + 1
		lines = append(lines, fmt.Sprintf("iface=$(find_nic %s)", shellSingleQuote(mac)))
		lines = append(lines, fmt.Sprintf(
			"if [ -z \"$iface\" ]; then if dladm show-phys vioif%d >/dev/null 2>&1; then iface=vioif%d; elif dladm show-phys e1000g%d >/dev/null 2>&1; then iface=e1000g%d; else iface=net%d; fi; fi",
			idx, idx, idx, idx, idx,
		))
		lines = append(lines, "ipadm delete-addr \"${iface}/v4\" >/dev/null 2>&1 || true")
		if nic.MTU > 0 && nic.MTU != 1500 {
			lines = append(lines, fmt.Sprintf("dladm set-linkprop -p mtu=%d \"$iface\" >/dev/null 2>&1 || true", nic.MTU))
		}
		lines = append(lines, "ipadm create-ip \"$iface\" >/dev/null 2>&1 || ipadm create-if \"$iface\" >/dev/null 2>&1 || ifconfig \"$iface\" plumb >/dev/null 2>&1 || true")
		ip := strings.TrimSpace(nic.IP)
		switch {
		case ip == "dhcp":
			lines = append(lines, "ipadm create-addr -T dhcp \"${iface}/v4\" >/dev/null 2>&1 || ifconfig \"$iface\" dhcp start >/dev/null 2>&1 || true")
		case ip != "":
			addrOnly := ip
			mask := "255.255.255.0"
			if pfx, err := netip.ParsePrefix(ip); err == nil {
				addrOnly = pfx.Addr().String()
				mask = prefixToNetmask(pfx)
			}
			lines = append(lines, fmt.Sprintf(
				"ipadm create-addr -T static -a local=%s \"${iface}/v4\" >/dev/null 2>&1 || ifconfig \"$iface\" %s netmask %s up",
				shellSingleQuote(ip), shellSingleQuote(addrOnly), shellSingleQuote(mask),
			))
		}
	}
	return strings.Join(lines, "\n")
}

func buildLinuxSSHNetScript(spec config.MachineSpec) string {
	qHost := shellSingleQuote(spec.Hostname)
	var lines []string
	lines = append(lines, "set -eu")
	lines = append(lines, `PATH="/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"; export PATH`)
	lines = append(lines, fmt.Sprintf("hostnamectl set-hostname %s >/dev/null 2>&1 || hostname %s || true", qHost, qHost))
	lines = append(lines, fmt.Sprintf("printf '%%s\\n' %s > /etc/hostname.tmp 2>/dev/null && mv /etc/hostname.tmp /etc/hostname 2>/dev/null || true", qHost))
	lines = append(lines, fmt.Sprintf(
		"if [ -f /etc/hosts ]; then awk -v h=%s '/^127\\.0\\.1\\.1[[:space:]]/ { if (!d) { print \"127.0.1.1\\t\" h; d=1 }; next } { print } END { if (!d) print \"127.0.1.1\\t\" h }' /etc/hosts > /etc/hosts.tmp && chmod 0644 /etc/hosts.tmp && mv /etc/hosts.tmp /etc/hosts; fi",
		qHost,
	))
	lines = append(lines, "rm -f /etc/network/interfaces.d/90-gorgon-* 2>/dev/null || true")

	if len(spec.NICs) > 0 {
		lines = append(lines, `find_nic() {
  want="$1"
  for p in /sys/class/net/*/address; do
    [ -f "$p" ] || continue
    got=$(tr 'A-F' 'a-f' < "$p")
    if [ "$got" = "$want" ]; then
      basename "$(dirname "$p")"
      return 0
    fi
  done
  return 1
}`)
	}

	for _, nic := range spec.NICs {
		mac := strings.ToLower(strings.TrimSpace(nic.MAC))
		lines = append(lines, fmt.Sprintf("iface=$(find_nic %s || true)", shellSingleQuote(mac)))
		lines = append(lines, "if [ -n \"$iface\" ]; then")
		if nic.MTU > 0 && nic.MTU != 1500 {
			lines = append(lines, fmt.Sprintf("  ip link set dev \"$iface\" mtu %d", nic.MTU))
		}
		ip := strings.TrimSpace(nic.IP)
		switch {
		case ip == "dhcp":
			lines = append(lines, "  ip link set dev \"$iface\" up")
			lines = append(lines, "  dhclient \"$iface\" >/dev/null 2>&1 || dhcpcd -n \"$iface\" >/dev/null 2>&1 || udhcpc -i \"$iface\" -n -q >/dev/null 2>&1 || true")
			lines = append(lines, "  if [ -d /etc/network/interfaces.d ]; then tmpif=\"/etc/network/interfaces.d/.90-gorgon-${iface}.tmp.$$\"; printf 'auto %s\\niface %s inet dhcp\\n' \"$iface\" \"$iface\" > \"$tmpif\" && chmod 0644 \"$tmpif\" && mv \"$tmpif\" \"/etc/network/interfaces.d/90-gorgon-${iface}\"; fi")
		case ip != "":
			addrOnly := strings.Split(ip, "/")[0]
			lines = append(lines, fmt.Sprintf("  if ! ip -4 addr show dev \"$iface\" | grep -q -F %s; then", shellSingleQuote(addrOnly+"/")))
			lines = append(lines, "    ip -4 addr flush dev \"$iface\" scope global >/dev/null 2>&1 || ip -4 addr flush dev \"$iface\" >/dev/null 2>&1 || true")
			lines = append(lines, fmt.Sprintf("    ip addr add %s dev \"$iface\"", shellSingleQuote(ip)))
			lines = append(lines, "  fi")
			lines = append(lines, "  ip link set dev \"$iface\" up")
			if gw := strings.TrimSpace(nic.Gateway); gw != "" {
				lines = append(lines, fmt.Sprintf("  ip route replace default via %s dev \"$iface\" 2>/dev/null || true", shellSingleQuote(gw)))
			}
			var ifupStanza []string
			ifupStanza = append(ifupStanza, "auto $iface", "iface $iface inet static", "  address "+ip)
			if nic.MTU > 0 && nic.MTU != 1500 {
				ifupStanza = append(ifupStanza, fmt.Sprintf("  mtu %d", nic.MTU))
			}
			if gw := strings.TrimSpace(nic.Gateway); gw != "" {
				ifupStanza = append(ifupStanza, "  gateway "+gw)
			}
			lines = append(lines, fmt.Sprintf(
				"  if [ -d /etc/network/interfaces.d ]; then tmpif=\"/etc/network/interfaces.d/.90-gorgon-${iface}.tmp.$$\"; cat > \"$tmpif\" << EOF_GORGON_IF\n%s\nEOF_GORGON_IF\n    chmod 0644 \"$tmpif\" && mv \"$tmpif\" \"/etc/network/interfaces.d/90-gorgon-${iface}\"\n  fi",
				strings.Join(ifupStanza, "\n"),
			))
		default:
			lines = append(lines, "  ip link set dev \"$iface\" up")
		}
		lines = append(lines, "fi")
	}
	return strings.Join(lines, "\n")
}

func prefixToNetmask(pfx netip.Prefix) string {
	bits := pfx.Bits()
	if bits < 0 || bits > 32 {
		return "255.255.255.0"
	}
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}
