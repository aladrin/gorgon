#!/bin/sh
set -eu

ACTION="${1:-test}"
SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
GORGON_BIN="${GORGON_BIN:-/usr/local/bin/gorgon}"
STAGE_DIR="${GORGON_TESTBED_DIR:-${HOME}/testbeds/gorgon}"

if [ "$(id -un)" = "github" ]; then
	echo "ERROR: run bootstrap.sh as the ephemeral 'gorgon' user (not 'github')" >&2
	exit 1
fi

stage_workspace() {
	mkdir -p "${STAGE_DIR}/fixtures" "${STAGE_DIR}/scripts"
	cp "${SRC_DIR}/gorgon.yaml" "${STAGE_DIR}/gorgon.yaml"
	cp -R "${SRC_DIR}/fixtures/." "${STAGE_DIR}/fixtures/"
	cp -R "${SRC_DIR}/scripts/." "${STAGE_DIR}/scripts/"
	chmod 0755 "${STAGE_DIR}/scripts/verify-guest.sh"
	echo "==> Staged master testbed from ${SRC_DIR} -> ${STAGE_DIR}"
	if command -v lsattr >/dev/null 2>&1; then
		lsattr -d "${STAGE_DIR}" || true
	fi
}

clean_workspace() {
	if [ -f "${STAGE_DIR}/gorgon.yaml" ]; then
		(cd "${STAGE_DIR}" && "${GORGON_BIN}" destroy -f || true)
	fi
	rm -rf "${STAGE_DIR}"
	echo "==> Cleaned ephemeral testbed ${STAGE_DIR}"
}

run_acceptance() {
	stage_workspace
	cd "${STAGE_DIR}"

	trap '"${GORGON_BIN}" destroy -f >/dev/null 2>&1 || true' INT TERM

	if [ -d "${STAGE_DIR}/.gorgon/machines" ]; then
		echo "==> Tearing down pre-existing VMs before cold-clone acceptance pass..."
		"${GORGON_BIN}" destroy -f || true
	fi

	echo "==> [1/7] Validating gorgon.yaml & host KVM readiness..."
	"${GORGON_BIN}" doctor
	"${GORGON_BIN}" validate

	echo "==> [2/7] Booting & provisioning multi-OS fleet (Rocky 9, Debian 12 amd64/arm64, Devuan sysvinit, OpenBSD 8.0)..."
	"${GORGON_BIN}" up
	"${GORGON_BIN}" status
	"${GORGON_BIN}" global-status

	echo "==> [3/7] Verifying gorgon SSH user, absence of vagrant user, sudo/doas/sysvinit provisioners, and file uploads..."
	for vm in rocky9 deb12-amd64 devuan6 obsd80 deb12-arm64; do
		"${GORGON_BIN}" ssh "${vm}" -c 'test "$(id -un)" = "gorgon" && ! id vagrant >/dev/null 2>&1'
		echo "  ${vm}: user=gorgon (no vagrant account) OK"
	done
	"${GORGON_BIN}" ssh rocky9 -c "grep -q 'gorgon-multi-os-fixture-v1' /tmp/gorgon-fixtures/fixtures/hello.txt && grep -q 'Linux x86_64 uid=0' /var/tmp/gorgon-verified.txt"
	"${GORGON_BIN}" ssh deb12-amd64 -c "grep -q 'Linux x86_64 uid=0' /var/tmp/gorgon-verified.txt"
	"${GORGON_BIN}" ssh devuan6 -c 'grep -q "Linux x86_64 uid=0" /var/tmp/gorgon-verified.txt && test "$(ps -p 1 -o comm=)" = "init" && test ! -d /run/systemd/system'
	"${GORGON_BIN}" ssh obsd80 -c "grep -q 'OpenBSD amd64 uid=0' /var/tmp/gorgon-verified.txt"
	"${GORGON_BIN}" ssh deb12-arm64 -c "grep -q 'Linux aarch64 uid=0' /var/tmp/gorgon-verified.txt"

	echo "==> [4/7] Verifying rootless MTU-9000 L2 switch reachability across all guests..."
	for peer in 10.241.10.12 10.241.10.13 10.241.10.14 10.241.10.15; do
		"${GORGON_BIN}" ssh rocky9 -c "ping -c 2 -W 3 ${peer} >/dev/null"
		echo "  rocky9 -> ${peer}: L2 ICMP OK"
	done
	"${GORGON_BIN}" ssh rocky9 -c "ping -M do -s 8972 -c 2 -W 3 10.241.10.13 >/dev/null"
	echo "  rocky9 -> 10.241.10.13 (obsd80): DF jumbo 9000B ICMP OK"
	"${GORGON_BIN}" ssh rocky9 -c "ping -M do -s 8972 -c 2 -W 3 10.241.10.15 >/dev/null"
	echo "  rocky9 -> 10.241.10.15 (devuan6 sysvinit): DF jumbo 9000B ICMP OK"

	echo "==> [5/7] Verifying QMP query-blockstats and L2 switch counters + chaos controls..."
	"${GORGON_BIN}" chaos set --network test-lan --vm obsd80 --drop-tcp 9944
	"${GORGON_BIN}" chaos clear
	"${GORGON_BIN}" stats

	echo "==> [6/7] Verifying live QMP snapshot push/pop (OpenBSD 8.0) & UEFI disk snapshot (arm64)..."
	"${GORGON_BIN}" snapshot push obsd80
	"${GORGON_BIN}" ssh obsd80 -c "echo mutated > /tmp/ephemeral-before-pop && test -f /tmp/ephemeral-before-pop"
	"${GORGON_BIN}" snapshot pop obsd80
	"${GORGON_BIN}" ssh obsd80 -c "test ! -e /tmp/ephemeral-before-pop"
	echo "  obsd80 live QMP snapshot push/pop rollback: OK"

	"${GORGON_BIN}" snapshot save deb12-arm64 clean-arm
	"${GORGON_BIN}" ssh deb12-arm64 -c "echo mutated > /tmp/arm-mutated && test -f /tmp/arm-mutated"
	"${GORGON_BIN}" snapshot restore deb12-arm64 clean-arm
	"${GORGON_BIN}" ssh deb12-arm64 -c "test ! -e /tmp/arm-mutated"
	echo "  deb12-arm64 UEFI snapshot save/restore rollback: OK"

	echo "==> [7/7] Destroying ephemeral VMs and asserting zero stray QEMU/_switchd processes..."
	"${GORGON_BIN}" destroy -f
	if pgrep -u "$(id -u)" -f 'qemu-system-|_switchd' >/dev/null 2>&1; then
		echo "ERROR: leftover QEMU or _switchd process detected after destroy" >&2
		pgrep -u "$(id -u)" -af 'qemu-system-|_switchd' >&2
		exit 1
	fi
	echo "==> Stage G4 multi-OS acceptance PASSED (cached golden boxes retained in ~/.gorgon.d/boxes)"
}

case "${ACTION}" in
	stage) stage_workspace ;;
	clean) clean_workspace ;;
	test)  run_acceptance ;;
	*)
		echo "Usage: $0 [stage|test|clean]" >&2
		exit 1
		;;
esac
