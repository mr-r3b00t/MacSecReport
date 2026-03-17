#!/bin/bash
# ============================================================================
# MacSecAudit Runner
# Checks for admin privileges and runs the audit with elevated access
# for more accurate results from systemsetup and other privileged checks.
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AUDIT_SCRIPT="${SCRIPT_DIR}/mac_security_audit.sh"

if [ ! -f "$AUDIT_SCRIPT" ]; then
    echo "Error: mac_security_audit.sh not found in ${SCRIPT_DIR}"
    exit 1
fi

# Check if running as root / with sudo
if [ "$(id -u)" -eq 0 ]; then
    echo "[+] Running with administrator privileges."
    bash "$AUDIT_SCRIPT" "$@"
else
    echo "============================================"
    echo "  MacSecAudit requires administrator rights"
    echo "============================================"
    echo ""
    echo "Some checks (SSH status, Remote Apple Events,"
    echo "firewall settings, TCC database, etc.) need"
    echo "elevated privileges for accurate results."
    echo ""
    echo "Requesting sudo access..."
    echo ""
    sudo bash "$AUDIT_SCRIPT" "$@"
fi
