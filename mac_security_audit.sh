#!/bin/bash
# ============================================================================
# MacSecAudit - macOS Security Configuration Audit Tool
# ============================================================================
# Generates an HTML report covering:
#   - Identity Management
#   - Shared Services
#   - Remote Management
#   - Disk Encryption
#   - Patching (OS & Third-Party)
#   - OS Security Good Practices
#   - iCloud Configuration
#   - Network Security
#
# Framework mappings: Cyber Essentials, ISO 27001, CMMC, NIST 800-171, CIS
# ============================================================================

set +e

REPORT_DIR="$(pwd)/reports"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
REPORT_FILE="${REPORT_DIR}/macsecaudit_${TIMESTAMP}.html"
HOSTNAME=$(hostname)
OS_VERSION=$(sw_vers -productVersion 2>/dev/null || echo "Unknown")
BUILD_VERSION=$(sw_vers -buildVersion 2>/dev/null || echo "Unknown")
SERIAL=$(system_profiler SPHardwareDataType 2>/dev/null | awk '/Serial Number/{print $NF}' || echo "Unknown")
HARDWARE_MODEL=$(system_profiler SPHardwareDataType 2>/dev/null | awk -F': ' '/Model Name/{print $2}' || echo "Unknown")
CURRENT_USER=$(whoami)
AUDIT_DATE=$(date "+%Y-%m-%d %H:%M:%S %Z")

mkdir -p "$REPORT_DIR"

# Counters
PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0
INFO_COUNT=0
TOTAL_CHECKS=0

# Results storage
RESULTS=""

# Per-framework tracking (bash 3.2 compatible - no assoc arrays)
# Format: FW_<framework>_<STATUS>=count
# Frameworks: CE_AC CE_SC CE_FW CE_PM CE_DP ISO27001 CMMC NIST CIS
for _fw in CE_AC CE_SC CE_FW CE_PM CE_DP ISO27001 CMMC NIST CIS; do
    eval "FW_${_fw}_PASS=0"
    eval "FW_${_fw}_FAIL=0"
    eval "FW_${_fw}_WARN=0"
    eval "FW_${_fw}_INFO=0"
    eval "FW_${_fw}_TOTAL=0"
done

# ============================================================================
# Helper Functions
# ============================================================================

add_result() {
    local category="$1"
    local check_name="$2"
    local status="$3"  # PASS, FAIL, WARN, INFO
    local detail="$4"
    local frameworks="$5"  # comma-separated framework tags
    local recommendation="${6:-}"

    TOTAL_CHECKS=$((TOTAL_CHECKS + 1))
    case "$status" in
        PASS) PASS_COUNT=$((PASS_COUNT + 1)) ;;
        FAIL) FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
        WARN) WARN_COUNT=$((WARN_COUNT + 1)) ;;
        INFO) INFO_COUNT=$((INFO_COUNT + 1)) ;;
    esac

    # Escape HTML special chars in detail and recommendation
    detail=$(echo "$detail" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
    recommendation=$(echo "$recommendation" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')

    local status_lower
    status_lower=$(echo "$status" | tr 'A-Z' 'a-z')

    # Track per-framework compliance
    local _fw_tag
    for _fw_tag in $(echo "$frameworks" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'); do
        local _fw_key=""
        case "$_fw_tag" in
            CE-AC)   _fw_key="CE_AC" ;;
            CE-SC)   _fw_key="CE_SC" ;;
            CE-FW)   _fw_key="CE_FW" ;;
            CE-PM)   _fw_key="CE_PM" ;;
            CE-DP)   _fw_key="CE_DP" ;;
            ISO27001*) _fw_key="ISO27001" ;;
            CMMC*)   _fw_key="CMMC" ;;
            NIST*)   _fw_key="NIST" ;;
            CIS*)    _fw_key="CIS" ;;
        esac
        if [ -n "$_fw_key" ]; then
            eval "FW_${_fw_key}_${status}=\$(( \${FW_${_fw_key}_${status}} + 1 ))"
            eval "FW_${_fw_key}_TOTAL=\$(( \${FW_${_fw_key}_TOTAL} + 1 ))"
        fi
    done

    RESULTS="${RESULTS}<tr class=\"result-${status_lower}\" data-category=\"${category}\" data-status=\"${status}\">"
    RESULTS="${RESULTS}<td><span class=\"badge badge-${status_lower}\">${status}</span></td>"
    RESULTS="${RESULTS}<td>${category}</td>"
    RESULTS="${RESULTS}<td>${check_name}</td>"
    RESULTS="${RESULTS}<td>${detail}</td>"
    RESULTS="${RESULTS}<td class=\"frameworks\">${frameworks}</td>"
    RESULTS="${RESULTS}<td>${recommendation}</td>"
    RESULTS="${RESULTS}</tr>"
}

run_check() {
    # Wrapper to catch errors in individual checks
    local check_name="$1"
    shift
    "$@" 2>/dev/null || true
}

# ============================================================================
# SECTION 1: Identity Management
# ============================================================================
check_identity_management() {
    local cat="Identity Management"

    # 1.1 Password policy
    local pw_policy
    pw_policy=$(pwpolicy -getaccountpolicies 2>/dev/null || echo "")
    if echo "$pw_policy" | grep -q "policyAttributePassword"; then
        add_result "$cat" "Password Policy Configured" "PASS" \
            "Account password policies are configured via pwpolicy." \
            "CE-AC, ISO27001-A.9.4, CMMC-IA.L2-3.5.7, NIST-IA-5" ""
    else
        add_result "$cat" "Password Policy Configured" "WARN" \
            "No custom password policies detected via pwpolicy. May be managed by MDM or directory service." \
            "CE-AC, ISO27001-A.9.4, CMMC-IA.L2-3.5.7, NIST-IA-5" \
            "Configure password complexity, length, and history requirements via MDM or pwpolicy."
    fi

    # 1.2 Check for guest account
    local guest_status
    guest_status=$(defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null || echo "not_found")
    if [ "$guest_status" = "0" ] || [ "$guest_status" = "not_found" ]; then
        add_result "$cat" "Guest Account Disabled" "PASS" \
            "Guest account is disabled." \
            "CE-AC, ISO27001-A.9.2, CMMC-AC.L2-3.1.1, CIS-6.1.3" ""
    else
        add_result "$cat" "Guest Account Disabled" "FAIL" \
            "Guest account is ENABLED. This allows unauthenticated access to the system." \
            "CE-AC, ISO27001-A.9.2, CMMC-AC.L2-3.1.1, CIS-6.1.3" \
            "Disable guest account: System Settings > Users & Groups > Guest User > disable."
    fi

    # 1.3 Auto-login
    local auto_login
    auto_login=$(defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null || echo "not_set")
    if [ "$auto_login" = "not_set" ]; then
        add_result "$cat" "Auto-Login Disabled" "PASS" \
            "Automatic login is not configured." \
            "CE-AC, ISO27001-A.9.4, CMMC-AC.L2-3.1.1, CIS-6.1.1" ""
    else
        add_result "$cat" "Auto-Login Disabled" "FAIL" \
            "Auto-login is enabled for user: ${auto_login}. Physical access bypasses authentication." \
            "CE-AC, ISO27001-A.9.4, CMMC-AC.L2-3.1.1, CIS-6.1.1" \
            "Disable auto-login: System Settings > Users & Groups > Login Options > Automatic login: Off."
    fi

    # 1.4 Screen lock / screensaver password
    local ss_ask_pw
    ss_ask_pw=$(defaults read com.apple.screensaver askForPassword 2>/dev/null || echo "not_set")
    local ss_delay
    ss_delay=$(defaults read com.apple.screensaver askForPasswordDelay 2>/dev/null || echo "not_set")
    if [ "$ss_ask_pw" = "1" ]; then
        if [ "$ss_delay" = "0" ]; then
            add_result "$cat" "Screen Lock Requires Password Immediately" "PASS" \
                "Password is required immediately when screen saver activates or display sleeps." \
                "CE-AC, ISO27001-A.11.2, CMMC-AC.L2-3.1.10, CIS-6.1.2" ""
        else
            add_result "$cat" "Screen Lock Requires Password Immediately" "WARN" \
                "Password is required but with a ${ss_delay}-second delay after screen lock." \
                "CE-AC, ISO27001-A.11.2, CMMC-AC.L2-3.1.10, CIS-6.1.2" \
                "Set password delay to 0: defaults write com.apple.screensaver askForPasswordDelay -int 0"
        fi
    else
        add_result "$cat" "Screen Lock Requires Password Immediately" "FAIL" \
            "Screen saver/lock does NOT require a password. Anyone can access the unlocked session." \
            "CE-AC, ISO27001-A.11.2, CMMC-AC.L2-3.1.10, CIS-6.1.2" \
            "Enable: System Settings > Lock Screen > Require password after screen saver: Immediately."
    fi

    # 1.5 Login window shows name/password vs user list
    local login_window
    login_window=$(defaults read /Library/Preferences/com.apple.loginwindow SHOWFULLNAME 2>/dev/null || true)
    if [ "$login_window" = "1" ]; then
        add_result "$cat" "Login Window Shows Name and Password Fields" "PASS" \
            "Login window shows name and password fields (does not reveal usernames)." \
            "ISO27001-A.9.4, CMMC-AC.L2-3.1.1, CIS-6.1.4" ""
    else
        add_result "$cat" "Login Window Shows Name and Password Fields" "WARN" \
            "Login window shows a list of users, which reveals valid usernames." \
            "ISO27001-A.9.4, CMMC-AC.L2-3.1.1, CIS-6.1.4" \
            "Set to name/password: defaults write /Library/Preferences/com.apple.loginwindow SHOWFULLNAME -bool true"
    fi

    # 1.6 Check number of admin users
    local admin_users
    admin_users=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/GroupMembership: //' || echo "")
    local admin_count
    admin_count=$(echo "$admin_users" | wc -w | tr -d ' ')
    if [ "$admin_count" -le 1 ]; then
        add_result "$cat" "Admin User Count" "PASS" \
            "Only ${admin_count} admin user(s): ${admin_users}" \
            "CE-AC, ISO27001-A.9.2, CMMC-AC.L2-3.1.5, CIS-5.6" ""
    elif [ "$admin_count" -le 2 ]; then
        add_result "$cat" "Admin User Count" "WARN" \
            "${admin_count} admin users found: ${admin_users}. Limit admin accounts to reduce attack surface." \
            "CE-AC, ISO27001-A.9.2, CMMC-AC.L2-3.1.5, CIS-5.6" \
            "Review admin users and remove unnecessary admin privileges."
    else
        add_result "$cat" "Admin User Count" "FAIL" \
            "${admin_count} admin users found: ${admin_users}. Excessive admin accounts increase risk." \
            "CE-AC, ISO27001-A.9.2, CMMC-AC.L2-3.1.5, CIS-5.6" \
            "Reduce admin users to minimum necessary. Use standard accounts for daily use."
    fi

    # 1.7 Root user status
    local root_status
    root_status=$(dscl . -read /Users/root AuthenticationAuthority 2>/dev/null || echo "disabled")
    if echo "$root_status" | grep -qi "DisabledUser\|No such key\|disabled"; then
        add_result "$cat" "Root User Disabled" "PASS" \
            "The root user account is disabled." \
            "CE-AC, ISO27001-A.9.2, CMMC-AC.L2-3.1.5, CIS-5.6" ""
    else
        add_result "$cat" "Root User Disabled" "FAIL" \
            "The root user account appears to be ENABLED." \
            "CE-AC, ISO27001-A.9.2, CMMC-AC.L2-3.1.5, CIS-5.6" \
            "Disable root user: Directory Utility > Edit menu > Disable Root User."
    fi

    # 1.8 Sudo timeout
    local sudo_timeout
    if grep -q "timestamp_timeout" /etc/sudoers 2>/dev/null; then
        sudo_timeout=$(grep "timestamp_timeout" /etc/sudoers 2>/dev/null | head -1)
        add_result "$cat" "Sudo Timeout Configured" "INFO" \
            "Custom sudo timeout found: ${sudo_timeout}" \
            "ISO27001-A.9.4, CMMC-AC.L2-3.1.11" ""
    else
        add_result "$cat" "Sudo Timeout Configured" "INFO" \
            "Default sudo timeout (5 minutes) is in use." \
            "ISO27001-A.9.4, CMMC-AC.L2-3.1.11" \
            "Consider reducing sudo timeout: add 'Defaults timestamp_timeout=0' to /etc/sudoers."
    fi

    # 1.9 Touch ID / biometric
    local touchid
    if bioutil -rs 2>/dev/null | grep -q "functionality: 1"; then
        local finger_count
        finger_count=$(bioutil -c 2>/dev/null | grep -c "fingerprint" || true)
        add_result "$cat" "Touch ID Enabled" "INFO" \
            "Touch ID is available and enabled with enrolled fingerprints." \
            "ISO27001-A.9.4, CMMC-IA.L2-3.5.3" ""
    else
        add_result "$cat" "Touch ID Enabled" "INFO" \
            "Touch ID is either not available on this hardware or not configured." \
            "ISO27001-A.9.4, CMMC-IA.L2-3.5.3" \
            "Enable Touch ID if hardware supports it for convenient multi-factor authentication."
    fi

    # 1.10 Check for MDM enrollment
    local mdm_check
    mdm_check=$(profiles status -type enrollment 2>/dev/null || echo "")
    if echo "$mdm_check" | grep -qi "MDM enrollment: Yes\|Enrolled via DEP: Yes"; then
        add_result "$cat" "MDM Enrollment" "PASS" \
            "Device is enrolled in MDM (Mobile Device Management)." \
            "CE-AC, ISO27001-A.6.2, CMMC-CM.L2-3.4.1" ""
    else
        add_result "$cat" "MDM Enrollment" "WARN" \
            "Device does not appear to be enrolled in an MDM solution." \
            "CE-AC, ISO27001-A.6.2, CMMC-CM.L2-3.4.1" \
            "Enroll device in an MDM solution for centralized policy management."
    fi
}

# ============================================================================
# SECTION 2: Shared Services
# ============================================================================
check_shared_services() {
    local cat="Shared Services"

    # 2.1 File Sharing (SMB)
    local smb_status
    smb_status=$(launchctl list 2>/dev/null | grep -c "com.apple.smbd" || true)
    if [ "$smb_status" -eq 0 ]; then
        add_result "$cat" "File Sharing (SMB) Disabled" "PASS" \
            "SMB file sharing is not running." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.1" ""
    else
        add_result "$cat" "File Sharing (SMB) Disabled" "FAIL" \
            "SMB file sharing (smbd) is RUNNING. This exposes files over the network." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.1" \
            "Disable: System Settings > General > Sharing > File Sharing: Off."
    fi

    # 2.2 AirDrop
    local airdrop
    airdrop=$(defaults read com.apple.sharingd DiscoverableMode 2>/dev/null || echo "not_set")
    case "$airdrop" in
        "Off"|"not_set")
            add_result "$cat" "AirDrop Configuration" "PASS" \
                "AirDrop discoverability is off." \
                "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" ""
            ;;
        "Contacts Only")
            add_result "$cat" "AirDrop Configuration" "INFO" \
                "AirDrop is set to Contacts Only." \
                "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" ""
            ;;
        "Everyone")
            add_result "$cat" "AirDrop Configuration" "WARN" \
                "AirDrop is set to Everyone - anyone nearby can send files." \
                "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" \
                "Set AirDrop to Contacts Only or Off to reduce unwanted file transfers."
            ;;
        *)
            add_result "$cat" "AirDrop Configuration" "INFO" \
                "AirDrop discoverability: ${airdrop}" \
                "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" ""
            ;;
    esac

    # 2.3 Bluetooth Sharing
    local bt_share
    bt_share=$(defaults read com.apple.Bluetooth PrefKeyServicesEnabled 2>/dev/null || echo "0")
    if [ "$bt_share" != "1" ]; then
        add_result "$cat" "Bluetooth Sharing Disabled" "PASS" \
            "Bluetooth sharing is disabled." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.5" ""
    else
        add_result "$cat" "Bluetooth Sharing Disabled" "FAIL" \
            "Bluetooth sharing is ENABLED." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.5" \
            "Disable: System Settings > General > Sharing > Bluetooth Sharing: Off."
    fi

    # 2.4 Internet Sharing
    local inet_sharing
    inet_sharing=$(defaults read /Library/Preferences/SystemConfiguration/com.apple.nat NAT 2>/dev/null | grep -c "Enabled = 1" || true)
    if [ "$inet_sharing" -eq 0 ]; then
        add_result "$cat" "Internet Sharing Disabled" "PASS" \
            "Internet sharing is disabled." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.6, CIS-4.4" ""
    else
        add_result "$cat" "Internet Sharing Disabled" "FAIL" \
            "Internet sharing is ENABLED. This turns the Mac into a network gateway." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.6, CIS-4.4" \
            "Disable: System Settings > General > Sharing > Internet Sharing: Off."
    fi

    # 2.5 Printer Sharing
    local printer_sharing
    printer_sharing=$(cupsctl 2>/dev/null | grep "_share_printers" | grep -c "1" || true)
    if [ "$printer_sharing" -eq 0 ]; then
        add_result "$cat" "Printer Sharing Disabled" "PASS" \
            "Printer sharing is disabled." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.3" ""
    else
        add_result "$cat" "Printer Sharing Disabled" "WARN" \
            "Printer sharing is ENABLED." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.3" \
            "Disable if not needed: System Settings > General > Sharing > Printer Sharing: Off."
    fi

    # 2.6 Media Sharing
    local media_sharing
    media_sharing=$(defaults read com.apple.amp.mediasharingd home-sharing-enabled 2>/dev/null || echo "0")
    if [ "$media_sharing" != "1" ]; then
        add_result "$cat" "Media Sharing Disabled" "PASS" \
            "Media/Home sharing is disabled." \
            "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" ""
    else
        add_result "$cat" "Media Sharing Disabled" "WARN" \
            "Media/Home sharing is ENABLED." \
            "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" \
            "Disable media sharing if not required."
    fi

    # 2.7 Content Caching
    local content_cache
    content_cache=$(defaults read /Library/Preferences/com.apple.AssetCache.plist Activated 2>/dev/null || echo "0")
    if [ "$content_cache" != "1" ]; then
        add_result "$cat" "Content Caching" "INFO" \
            "Content caching is not active." \
            "ISO27001-A.13.1" ""
    else
        add_result "$cat" "Content Caching" "INFO" \
            "Content caching is active. This caches Apple updates for local network." \
            "ISO27001-A.13.1" \
            "Review if content caching is appropriate for this device's role."
    fi
}

# ============================================================================
# SECTION 3: Remote Management
# ============================================================================
check_remote_management() {
    local cat="Remote Management"

    # 3.1 Remote Login (SSH)
    local ssh_status=0
    local ssh_output
    ssh_output=$(systemsetup -getremotelogin 2>/dev/null || echo "")
    if echo "$ssh_output" | grep -qi "Remote Login: On"; then
        ssh_status=1
    elif launchctl list 2>/dev/null | grep -q "com.openssh.sshd"; then
        ssh_status=1
    fi
    if [ "$ssh_status" -eq 0 ]; then
        add_result "$cat" "Remote Login (SSH) Disabled" "PASS" \
            "SSH remote login is disabled." \
            "CE-SC, ISO27001-A.13.1, CMMC-AC.L2-3.1.12, CIS-4.2" ""
    else
        # Check who has SSH access
        local ssh_users
        ssh_users=$(dscl . -read /Groups/com.apple.access_ssh GroupMembership 2>/dev/null || echo "All users")
        add_result "$cat" "Remote Login (SSH) Disabled" "WARN" \
            "SSH remote login is ENABLED. Access: ${ssh_users}" \
            "CE-SC, ISO27001-A.13.1, CMMC-AC.L2-3.1.12, CIS-4.2" \
            "Disable SSH if not needed, or restrict to specific users only."
    fi

    # 3.2 Remote Management (ARD / VNC)
    local ard_status
    ard_status=$(launchctl list 2>/dev/null | grep -c "com.apple.RemoteDesktop" || true)
    local vnc_status
    vnc_status=$(defaults read /Library/Preferences/com.apple.RemoteManagement.plist 2>/dev/null | grep -c "ARD_AllLocalUsers = 1" || true)
    if [ "$ard_status" -eq 0 ]; then
        add_result "$cat" "Remote Management (ARD) Disabled" "PASS" \
            "Apple Remote Desktop agent is not running." \
            "CE-SC, ISO27001-A.13.1, CMMC-AC.L2-3.1.12, CIS-4.6" ""
    else
        add_result "$cat" "Remote Management (ARD) Disabled" "WARN" \
            "Apple Remote Desktop agent is RUNNING." \
            "CE-SC, ISO27001-A.13.1, CMMC-AC.L2-3.1.12, CIS-4.6" \
            "Disable if not needed: System Settings > General > Sharing > Remote Management: Off."
    fi

    # 3.3 Screen Sharing
    local screen_sharing
    screen_sharing=$(launchctl list 2>/dev/null | grep -c "com.apple.screensharing" || true)
    if [ "$screen_sharing" -eq 0 ]; then
        add_result "$cat" "Screen Sharing Disabled" "PASS" \
            "Screen sharing service is not running." \
            "CE-SC, ISO27001-A.13.1, CMMC-AC.L2-3.1.12, CIS-4.1" ""
    else
        add_result "$cat" "Screen Sharing Disabled" "WARN" \
            "Screen sharing service is RUNNING." \
            "CE-SC, ISO27001-A.13.1, CMMC-AC.L2-3.1.12, CIS-4.1" \
            "Disable: System Settings > General > Sharing > Screen Sharing: Off."
    fi

    # 3.4 Remote Apple Events
    local remote_events_on=0
    local rae_output
    rae_output=$(systemsetup -getremoteappleevents 2>/dev/null || echo "")
    # Only match the actual status line, not error messages containing "on"
    if echo "$rae_output" | grep -qi "Remote Apple Events: On"; then
        remote_events_on=1
    fi
    # Fallback: check if eppc/AEServer service is loaded
    if launchctl list 2>/dev/null | grep -qi "eppc\|AEServer"; then
        remote_events_on=1
    fi
    if [ "$remote_events_on" -eq 0 ]; then
        add_result "$cat" "Remote Apple Events Disabled" "PASS" \
            "Remote Apple Events are disabled." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.2" ""
    else
        add_result "$cat" "Remote Apple Events Disabled" "FAIL" \
            "Remote Apple Events are ENABLED." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.2" \
            "Disable: System Settings > General > Sharing > Remote Apple Events: Off."
    fi

    # 3.5 SSH key-based auth check
    local ssh_config="/etc/ssh/sshd_config"
    if [ -f "$ssh_config" ] && [ "$ssh_status" -gt 0 ]; then
        local pw_auth
        pw_auth=$(grep -i "^PasswordAuthentication" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "yes")
        if [ "$pw_auth" = "no" ]; then
            add_result "$cat" "SSH Password Auth Disabled" "PASS" \
                "SSH password authentication is disabled (key-based only)." \
                "ISO27001-A.9.4, CMMC-IA.L2-3.5.3, NIST-IA-2" ""
        else
            add_result "$cat" "SSH Password Auth Disabled" "WARN" \
                "SSH allows password authentication. Key-based auth is more secure." \
                "ISO27001-A.9.4, CMMC-IA.L2-3.5.3, NIST-IA-2" \
                "Set PasswordAuthentication no in /etc/ssh/sshd_config."
        fi

        local root_login
        root_login=$(grep -i "^PermitRootLogin" "$ssh_config" 2>/dev/null | awk '{print $2}' || echo "yes")
        if [ "$root_login" = "no" ]; then
            add_result "$cat" "SSH Root Login Disabled" "PASS" \
                "SSH root login is disabled." \
                "ISO27001-A.9.4, CMMC-AC.L2-3.1.5, CIS-5.2.10" ""
        else
            add_result "$cat" "SSH Root Login Disabled" "WARN" \
                "SSH root login may be permitted (${root_login})." \
                "ISO27001-A.9.4, CMMC-AC.L2-3.1.5, CIS-5.2.10" \
                "Set PermitRootLogin no in /etc/ssh/sshd_config."
        fi
    fi
}

# ============================================================================
# SECTION 4: Disk Encryption
# ============================================================================
check_disk_encryption() {
    local cat="Disk Encryption"

    # 4.1 FileVault status
    local fv_status
    fv_status=$(fdesetup status 2>/dev/null || echo "Unknown")
    if echo "$fv_status" | grep -qi "FileVault is On"; then
        add_result "$cat" "FileVault Enabled" "PASS" \
            "FileVault full-disk encryption is ON." \
            "CE-DP, ISO27001-A.10.1, CMMC-SC.L2-3.13.11, CIS-5.1.1, NIST-SC-28" ""

        # 4.1a Check encryption type
        local fv_type
        fv_type=$(diskutil apfs list 2>/dev/null | grep -i "FileVault" | head -1 || echo "")
        add_result "$cat" "FileVault Encryption Detail" "INFO" \
            "Encryption: ${fv_status}. ${fv_type}" \
            "CE-DP, ISO27001-A.10.1, CMMC-SC.L2-3.13.11" ""
    else
        add_result "$cat" "FileVault Enabled" "FAIL" \
            "FileVault is NOT enabled. Data on disk is NOT encrypted at rest." \
            "CE-DP, ISO27001-A.10.1, CMMC-SC.L2-3.13.11, CIS-5.1.1, NIST-SC-28" \
            "Enable FileVault: System Settings > Privacy & Security > FileVault > Turn On."
    fi

    # 4.2 FileVault recovery key escrowed
    local fv_institutional
    fv_institutional=$(fdesetup hasinstitutionalrecoverykey 2>/dev/null || echo "false")
    local fv_personal
    fv_personal=$(fdesetup haspersonalrecoverykey 2>/dev/null || echo "false")
    if [ "$fv_institutional" = "true" ]; then
        add_result "$cat" "FileVault Recovery Key (Institutional)" "PASS" \
            "An institutional recovery key is configured (likely MDM-escrowed)." \
            "ISO27001-A.10.1, CMMC-SC.L2-3.13.11" ""
    elif [ "$fv_personal" = "true" ]; then
        add_result "$cat" "FileVault Recovery Key (Personal)" "WARN" \
            "A personal recovery key exists but no institutional key. Ensure it is securely stored." \
            "ISO27001-A.10.1, CMMC-SC.L2-3.13.11" \
            "Escrow the recovery key via MDM for centralized key management."
    else
        if echo "$fv_status" | grep -qi "FileVault is On"; then
            add_result "$cat" "FileVault Recovery Key" "WARN" \
                "FileVault is on but no recovery key detected." \
                "ISO27001-A.10.1, CMMC-SC.L2-3.13.11" \
                "Ensure a recovery key exists and is securely stored or escrowed."
        fi
    fi

    # 4.3 Encrypted volumes check
    local encrypted_vols
    encrypted_vols=$(diskutil apfs list 2>/dev/null | grep -i "encrypted\|FileVault" || echo "No APFS encryption info found")
    add_result "$cat" "APFS Encryption Status" "INFO" \
        "APFS volumes encryption summary collected." \
        "CE-DP, ISO27001-A.10.1, CMMC-SC.L2-3.13.11" ""

    # 4.4 External storage encryption
    local external_disks
    external_disks=$(diskutil list external 2>/dev/null || echo "")
    if [ -n "$external_disks" ] && [ "$external_disks" != "" ]; then
        local unencrypted_ext
        unencrypted_ext=$(diskutil list external 2>/dev/null | grep -v "APFS\|encrypted" | grep -c "disk" || true)
        add_result "$cat" "External Storage Detected" "WARN" \
            "External storage devices detected. Verify they are encrypted if containing sensitive data." \
            "CE-DP, ISO27001-A.10.1, CMMC-MP.L2-3.8.6" \
            "Use encrypted external drives or enable encryption on external volumes."
    else
        add_result "$cat" "External Storage Detected" "INFO" \
            "No external storage devices currently connected." \
            "CE-DP, ISO27001-A.10.1, CMMC-MP.L2-3.8.6" ""
    fi
}

# ============================================================================
# SECTION 5: Patching
# ============================================================================
check_patching() {
    local cat="Patching"

    # 5.1 macOS version check
    local major_ver
    major_ver=$(echo "$OS_VERSION" | cut -d. -f1)
    local minor_ver
    minor_ver=$(echo "$OS_VERSION" | cut -d. -f2)

    # Check if auto-update is enabled
    local auto_check
    auto_check=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled 2>/dev/null || echo "not_set")
    if [ "$auto_check" = "1" ]; then
        add_result "$cat" "Automatic Update Check Enabled" "PASS" \
            "Automatic checking for software updates is enabled." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.2" ""
    else
        add_result "$cat" "Automatic Update Check Enabled" "FAIL" \
            "Automatic checking for software updates is DISABLED." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.2" \
            "Enable: defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true"
    fi

    # 5.2 Auto download updates
    local auto_download
    auto_download=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload 2>/dev/null || echo "not_set")
    if [ "$auto_download" = "1" ]; then
        add_result "$cat" "Automatic Download of Updates" "PASS" \
            "Automatic download of updates is enabled." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.3" ""
    else
        add_result "$cat" "Automatic Download of Updates" "WARN" \
            "Automatic download of updates is disabled." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.3" \
            "Enable: defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool true"
    fi

    # 5.3 Auto install macOS updates
    local auto_install
    auto_install=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates 2>/dev/null || echo "not_set")
    if [ "$auto_install" = "1" ]; then
        add_result "$cat" "Automatic Install of macOS Updates" "PASS" \
            "Automatic installation of macOS updates is enabled." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.4" ""
    else
        add_result "$cat" "Automatic Install of macOS Updates" "WARN" \
            "Automatic installation of macOS updates is disabled." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.4" \
            "Enable: defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates -bool true"
    fi

    # 5.4 Critical security updates (XProtect, MRT, Gatekeeper)
    local critical_updates
    critical_updates=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall 2>/dev/null || echo "not_set")
    if [ "$critical_updates" = "1" ]; then
        add_result "$cat" "Critical Security Updates Auto-Install" "PASS" \
            "Automatic installation of critical security updates (XProtect, MRT) is enabled." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.5" ""
    else
        add_result "$cat" "Critical Security Updates Auto-Install" "FAIL" \
            "Automatic installation of critical security updates is DISABLED." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.5" \
            "Enable: defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true"
    fi

    # 5.5 App Store auto-update
    local appstore_auto
    appstore_auto=$(defaults read /Library/Preferences/com.apple.commerce AutoUpdate 2>/dev/null || echo "not_set")
    if [ "$appstore_auto" = "1" ]; then
        add_result "$cat" "App Store Auto-Update" "PASS" \
            "App Store automatic updates are enabled." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.6" ""
    else
        add_result "$cat" "App Store Auto-Update" "WARN" \
            "App Store automatic updates are not enabled." \
            "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1, CIS-1.6" \
            "Enable: defaults write /Library/Preferences/com.apple.commerce AutoUpdate -bool true"
    fi

    # 5.6 Last software update date
    local last_update
    last_update=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate LastSuccessfulDate 2>/dev/null || echo "Unknown")
    add_result "$cat" "Last Successful Update Check" "INFO" \
        "Last successful update check: ${last_update}" \
        "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1" \
        "Ensure updates are checked regularly (at least weekly)."

    # 5.7 OS version currency
    add_result "$cat" "macOS Version" "INFO" \
        "Current macOS version: ${OS_VERSION} (Build ${BUILD_VERSION}). Verify this is the latest supported version." \
        "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1" \
        "Compare against latest available macOS version at support.apple.com."

    # 5.8 XProtect version
    local xprotect_ver
    xprotect_ver=$(system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A2 "XProtect" | tail -1 | awk -F': ' '{print $2}' || echo "Unknown")
    add_result "$cat" "XProtect Version" "INFO" \
        "XProtect last update info collected. Ensure definitions are current." \
        "CE-PM, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""

    # 5.9 Third-party apps via Homebrew
    if command -v brew &>/dev/null; then
        local brew_outdated
        brew_outdated=$(brew outdated 2>/dev/null | head -20 || echo "")
        local brew_count
        brew_count=$(echo "$brew_outdated" | grep -c "." || true)
        if [ "$brew_count" -eq 0 ] || [ -z "$brew_outdated" ]; then
            add_result "$cat" "Homebrew Packages Up-to-Date" "PASS" \
                "All Homebrew packages are up to date." \
                "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1" ""
        else
            local outdated_list
            outdated_list=$(echo "$brew_outdated" | tr '\n' ', ' | sed 's/,$//')
            add_result "$cat" "Homebrew Packages Up-to-Date" "WARN" \
                "${brew_count} Homebrew packages have updates available: ${outdated_list}" \
                "CE-PM, ISO27001-A.12.6, CMMC-SI.L2-3.14.1" \
                "Run 'brew upgrade' to update all Homebrew packages."
        fi
    else
        add_result "$cat" "Homebrew Packages" "INFO" \
            "Homebrew is not installed. Third-party package patching not assessed via brew." \
            "CE-PM, ISO27001-A.12.6" ""
    fi
}

# ============================================================================
# SECTION 6: OS Security Good Practices
# ============================================================================
check_os_security() {
    local cat="OS Security"

    # 6.1 System Integrity Protection (SIP)
    local sip_status
    sip_status=$(csrutil status 2>/dev/null || echo "Unknown")
    if echo "$sip_status" | grep -qi "enabled"; then
        add_result "$cat" "System Integrity Protection (SIP)" "PASS" \
            "SIP is enabled. System files and processes are protected." \
            "CE-SC, ISO27001-A.12.1, CMMC-SI.L2-3.14.3, CIS-5.1.2" ""
    else
        add_result "$cat" "System Integrity Protection (SIP)" "FAIL" \
            "SIP is DISABLED. System files can be modified by malware or malicious actors." \
            "CE-SC, ISO27001-A.12.1, CMMC-SI.L2-3.14.3, CIS-5.1.2" \
            "Enable SIP: Boot to Recovery Mode (Cmd+R) > Terminal > csrutil enable."
    fi

    # 6.2 Gatekeeper
    local gatekeeper
    gatekeeper=$(spctl --status 2>/dev/null || echo "Unknown")
    if echo "$gatekeeper" | grep -qi "enabled\|assessments enabled"; then
        add_result "$cat" "Gatekeeper Enabled" "PASS" \
            "Gatekeeper is enabled. Only apps from identified developers or App Store can run." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2, CIS-5.1.3" ""
    else
        add_result "$cat" "Gatekeeper Enabled" "FAIL" \
            "Gatekeeper is DISABLED. Unsigned or unverified apps can be executed." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2, CIS-5.1.3" \
            "Enable: sudo spctl --master-enable"
    fi

    # 6.3 XProtect / Malware Removal Tool
    local xprotect_path="/Library/Apple/System/Library/CoreServices/XProtect.bundle"
    if [ -d "$xprotect_path" ]; then
        local xp_version
        xp_version=$(defaults read "${xprotect_path}/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        add_result "$cat" "XProtect Installed" "PASS" \
            "XProtect is installed (version: ${xp_version})." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
    else
        # Try alternate path
        local xprotect_alt="/System/Library/CoreServices/XProtect.bundle"
        if [ -d "$xprotect_alt" ]; then
            add_result "$cat" "XProtect Installed" "PASS" \
                "XProtect is installed." \
                "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
        else
            add_result "$cat" "XProtect Installed" "WARN" \
                "XProtect bundle not found at expected paths." \
                "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
        fi
    fi

    # 6.4 Firewall (Application Firewall)
    local fw_status
    fw_status=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null || echo "")
    if echo "$fw_status" | grep -qi "enabled"; then
        add_result "$cat" "Application Firewall Enabled" "PASS" \
            "macOS Application Firewall is enabled." \
            "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-3.1" ""

        # Check stealth mode
        local stealth
        stealth=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode 2>/dev/null || echo "")
        if echo "$stealth" | grep -qi "enabled"; then
            add_result "$cat" "Firewall Stealth Mode" "PASS" \
                "Firewall stealth mode is enabled. System does not respond to probes." \
                "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-3.2" ""
        else
            add_result "$cat" "Firewall Stealth Mode" "WARN" \
                "Firewall stealth mode is disabled. System responds to ICMP/network probes." \
                "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-3.2" \
                "Enable: /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on"
        fi
    else
        add_result "$cat" "Application Firewall Enabled" "FAIL" \
            "macOS Application Firewall is DISABLED." \
            "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-3.1" \
            "Enable: System Settings > Network > Firewall > Turn On."
    fi

    # 6.5 Secure Boot (Apple Silicon / T2)
    local secure_boot
    secure_boot=$(system_profiler SPiBridgeDataType 2>/dev/null || echo "")
    if echo "$secure_boot" | grep -qi "Secure Boot\|Full Security"; then
        add_result "$cat" "Secure Boot" "PASS" \
            "Secure Boot is configured." \
            "ISO27001-A.12.1, CMMC-SI.L2-3.14.1" ""
    else
        add_result "$cat" "Secure Boot" "INFO" \
            "Secure Boot status could not be determined (may be Apple Silicon with default Full Security)." \
            "ISO27001-A.12.1, CMMC-SI.L2-3.14.1" ""
    fi

    # 6.6 Signed System Volume
    local ssv_status
    ssv_status=$(csrutil authenticated-root status 2>/dev/null || echo "")
    if echo "$ssv_status" | grep -qi "enabled"; then
        add_result "$cat" "Signed System Volume (SSV)" "PASS" \
            "Signed System Volume is enabled." \
            "ISO27001-A.12.1, CMMC-SI.L2-3.14.3" ""
    else
        add_result "$cat" "Signed System Volume (SSV)" "INFO" \
            "SSV status: ${ssv_status:-Could not determine}." \
            "ISO27001-A.12.1, CMMC-SI.L2-3.14.3" ""
    fi

    # 6.7 Safari safe downloads
    local safari_safe
    safari_safe=$(defaults read com.apple.Safari AutoOpenSafeDownloads 2>/dev/null || echo "not_set")
    if [ "$safari_safe" = "0" ]; then
        add_result "$cat" "Safari Auto-Open Safe Downloads" "PASS" \
            "Safari does NOT automatically open 'safe' files after downloading." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2, CIS-6.3.6" ""
    else
        add_result "$cat" "Safari Auto-Open Safe Downloads" "WARN" \
            "Safari may automatically open downloaded files, which could execute malicious content." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2, CIS-6.3.6" \
            "Disable: Safari > Settings > General > uncheck 'Open safe files after downloading'."
    fi

    # 6.8 Audit / logging
    local audit_flags
    if [ -f /etc/security/audit_control ]; then
        audit_flags=$(grep "^flags:" /etc/security/audit_control 2>/dev/null || echo "not configured")
        add_result "$cat" "Security Auditing (BSM)" "PASS" \
            "Security auditing is configured. Flags: ${audit_flags}" \
            "ISO27001-A.12.4, CMMC-AU.L2-3.3.1, CIS-3.5" ""
    else
        add_result "$cat" "Security Auditing (BSM)" "WARN" \
            "Security audit configuration file not found." \
            "ISO27001-A.12.4, CMMC-AU.L2-3.3.1, CIS-3.5" \
            "Configure security auditing via /etc/security/audit_control."
    fi

    # 6.9 Install from App Store only
    local app_source
    app_source=$(spctl --status 2>/dev/null || echo "")
    local allow_identified
    allow_identified=$(defaults read com.apple.LaunchServices LSQuarantine 2>/dev/null || echo "")
    add_result "$cat" "App Installation Source Policy" "INFO" \
        "Gatekeeper controls app installation sources. Review System Settings > Privacy & Security > Allow apps from." \
        "CE-SC, ISO27001-A.12.2, CMMC-CM.L2-3.4.8" ""

    # 6.10 Privacy - Location Services
    local location_enabled
    location_enabled=$(defaults read /var/db/locationd/Library/Preferences/ByHost/com.apple.locationd LocationServicesEnabled 2>/dev/null || echo "unknown")
    if [ "$location_enabled" = "0" ]; then
        add_result "$cat" "Location Services" "INFO" \
            "Location Services are disabled." \
            "ISO27001-A.18.1, CMMC-AC.L2-3.1.22" ""
    else
        add_result "$cat" "Location Services" "INFO" \
            "Location Services are enabled. Review which apps have access." \
            "ISO27001-A.18.1, CMMC-AC.L2-3.1.22" \
            "Review: System Settings > Privacy & Security > Location Services."
    fi

    # 6.11 Privacy - Analytics sharing
    local analytics
    analytics=$(defaults read "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist" AutoSubmit 2>/dev/null || echo "unknown")
    if [ "$analytics" = "0" ]; then
        add_result "$cat" "Diagnostic Data Sharing" "PASS" \
            "Diagnostic and usage data sharing is disabled." \
            "ISO27001-A.18.1, CMMC-AC.L2-3.1.22" ""
    else
        add_result "$cat" "Diagnostic Data Sharing" "INFO" \
            "Diagnostic and usage data sharing may be enabled." \
            "ISO27001-A.18.1, CMMC-AC.L2-3.1.22" \
            "Review: System Settings > Privacy & Security > Analytics & Improvements."
    fi

    # 6.12 Firmware password (Intel) / Activation Lock (Apple Silicon)
    local chip_type
    chip_type=$(uname -m)
    if [ "$chip_type" = "arm64" ]; then
        add_result "$cat" "Activation Lock / Find My" "INFO" \
            "Apple Silicon detected. Activation Lock status should be verified via Apple ID / MDM." \
            "ISO27001-A.11.2, CMMC-PE.L2-3.10.1" ""
    else
        local fw_pass
        fw_pass=$(firmwarepasswd -check 2>/dev/null || echo "")
        if echo "$fw_pass" | grep -qi "Yes"; then
            add_result "$cat" "Firmware Password" "PASS" \
                "Firmware password is set." \
                "ISO27001-A.11.2, CMMC-PE.L2-3.10.1" ""
        else
            add_result "$cat" "Firmware Password" "WARN" \
                "Firmware password is not set. Physical attackers could boot from external media." \
                "ISO27001-A.11.2, CMMC-PE.L2-3.10.1" \
                "Set firmware password via Recovery Mode."
        fi
    fi
}

# ============================================================================
# SECTION 7: iCloud Configuration
# ============================================================================
check_icloud() {
    local cat="iCloud Configuration"

    # 7.1 iCloud account signed in
    local icloud_account
    icloud_account=$(defaults read MobileMeAccounts Accounts 2>/dev/null | grep -c "AccountID" || true)
    if [ "$icloud_account" -gt 0 ]; then
        add_result "$cat" "iCloud Account Signed In" "INFO" \
            "An iCloud account is signed in. Verify this is a corporate/approved account if required." \
            "ISO27001-A.9.2, CMMC-AC.L2-3.1.1" \
            "For managed environments, ensure only authorized Apple IDs are used."
    else
        add_result "$cat" "iCloud Account Signed In" "INFO" \
            "No iCloud account appears to be signed in." \
            "ISO27001-A.9.2, CMMC-AC.L2-3.1.1" ""
    fi

    # 7.2 iCloud Drive
    local icloud_drive
    icloud_drive=$(defaults read com.apple.bird optimize-storage 2>/dev/null || echo "not_set")
    if [ -d "$HOME/Library/Mobile Documents/com~apple~CloudDocs" ]; then
        add_result "$cat" "iCloud Drive Active" "WARN" \
            "iCloud Drive appears to be active. Files may sync to Apple's cloud." \
            "ISO27001-A.13.2, CMMC-SC.L2-3.13.8, CE-DP" \
            "For sensitive environments, consider disabling iCloud Drive or restricting synced folders."
    else
        add_result "$cat" "iCloud Drive Active" "INFO" \
            "iCloud Drive directory not found. May not be active." \
            "ISO27001-A.13.2, CMMC-SC.L2-3.13.8" ""
    fi

    # 7.3 Desktop & Documents sync
    local desktop_sync
    desktop_sync=$(defaults read com.apple.bird optimize-storage 2>/dev/null || echo "not_set")
    # Check for iCloud Desktop & Documents
    if [ -d "$HOME/Library/Mobile Documents/com~apple~CloudDocs/Desktop" ] || \
       [ -L "$HOME/Desktop" ] 2>/dev/null; then
        local desktop_is_synced
        desktop_is_synced=$(ls -la "$HOME/Desktop" 2>/dev/null | grep -c "Mobile Documents" || true)
        if [ "$desktop_is_synced" -gt 0 ]; then
            add_result "$cat" "Desktop & Documents iCloud Sync" "WARN" \
                "Desktop and/or Documents folders may be synced to iCloud." \
                "ISO27001-A.13.2, CMMC-SC.L2-3.13.8, CE-DP" \
                "Disable Desktop & Documents sync if handling sensitive/regulated data."
        else
            add_result "$cat" "Desktop & Documents iCloud Sync" "INFO" \
                "Desktop & Documents iCloud sync status could not be definitively determined." \
                "ISO27001-A.13.2, CMMC-SC.L2-3.13.8" ""
        fi
    else
        add_result "$cat" "Desktop & Documents iCloud Sync" "INFO" \
            "Desktop & Documents sync to iCloud does not appear active." \
            "ISO27001-A.13.2, CMMC-SC.L2-3.13.8" ""
    fi

    # 7.4 iCloud Keychain
    local icloud_keychain
    icloud_keychain=$(defaults read MobileMeAccounts Accounts 2>/dev/null | grep -c "KEYCHAIN" || true)
    if [ "$icloud_keychain" -gt 0 ]; then
        add_result "$cat" "iCloud Keychain" "INFO" \
            "iCloud Keychain appears to be enabled. Passwords sync across devices." \
            "ISO27001-A.9.4, CMMC-IA.L2-3.5.10" \
            "Verify iCloud Keychain usage aligns with organizational password management policy."
    else
        add_result "$cat" "iCloud Keychain" "INFO" \
            "iCloud Keychain status could not be determined." \
            "ISO27001-A.9.4, CMMC-IA.L2-3.5.10" ""
    fi

    # 7.5 iCloud Backup
    add_result "$cat" "iCloud Backup / Time Machine" "INFO" \
        "Review backup configuration. Ensure backups exist and are encrypted." \
        "ISO27001-A.12.3, CMMC-RE.L2-3.8.9" \
        "Configure Time Machine with encrypted backups. Check System Settings > Time Machine."

    # 7.6 Find My Mac
    local findmy
    findmy=$(defaults read com.apple.FindMyMac 2>/dev/null | grep -c "Enabled" || true)
    if nvram -x -p 2>/dev/null | grep -q "fmm-mobileme-token"; then
        add_result "$cat" "Find My Mac Enabled" "PASS" \
            "Find My Mac appears to be enabled (activation lock token present)." \
            "ISO27001-A.11.2, CMMC-PE.L2-3.10.1" ""
    else
        add_result "$cat" "Find My Mac Enabled" "WARN" \
            "Find My Mac may not be enabled." \
            "ISO27001-A.11.2, CMMC-PE.L2-3.10.1" \
            "Enable Find My Mac: System Settings > Apple ID > iCloud > Find My Mac."
    fi

    # 7.7 iCloud Private Relay
    add_result "$cat" "iCloud Private Relay" "INFO" \
        "Check if iCloud Private Relay is enabled for privacy. May conflict with network monitoring." \
        "ISO27001-A.13.1" \
        "Review: System Settings > Apple ID > iCloud > Private Relay."

    # 7.8 Advanced Data Protection
    add_result "$cat" "Advanced Data Protection" "INFO" \
        "Verify if Advanced Data Protection for iCloud is enabled (end-to-end encryption)." \
        "ISO27001-A.10.1, CMMC-SC.L2-3.13.11" \
        "Enable: System Settings > Apple ID > iCloud > Advanced Data Protection."
}

# ============================================================================
# SECTION 8: Network Security
# ============================================================================
check_network_security() {
    local cat="Network Security"

    # 8.1 Wi-Fi security
    local wifi_interface
    wifi_interface=$(networksetup -listallhardwareports 2>/dev/null | awk '/Wi-Fi|AirPort/{getline; print $2}' || echo "")
    if [ -n "$wifi_interface" ]; then
        local wifi_info
        wifi_info=$(networksetup -getairportnetwork "$wifi_interface" 2>/dev/null || echo "")
        local wifi_network
        wifi_network=$(echo "$wifi_info" | sed 's/Current Wi-Fi Network: //' || echo "Not connected")
        add_result "$cat" "Current Wi-Fi Network" "INFO" \
            "Wi-Fi: ${wifi_network}" \
            "CE-SC, ISO27001-A.13.1" ""

        # Check if auto-join for open networks is set
        local auto_join_open
        auto_join_open=$(defaults read /Library/Preferences/SystemConfiguration/com.apple.airport.preferences JoinMode 2>/dev/null || echo "not_set")
        add_result "$cat" "Wi-Fi Auto-Join Policy" "INFO" \
            "Review auto-join settings. Avoid auto-joining open/untrusted networks." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1" \
            "Disable auto-join for untrusted networks in System Settings > Wi-Fi."
    fi

    # 8.2 Known Wi-Fi networks
    local known_networks
    known_networks=$(networksetup -listpreferredwirelessnetworks "$wifi_interface" 2>/dev/null | tail -n +2 | sed 's/^[[:space:]]*//' || echo "")
    if [ -n "$known_networks" ]; then
        local net_count
        net_count=$(echo "$known_networks" | wc -l | tr -d ' ')
        add_result "$cat" "Saved Wi-Fi Networks" "INFO" \
            "${net_count} saved Wi-Fi network(s). Review and remove untrusted/old networks." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1" \
            "Remove old/unknown networks: networksetup -removepreferredwirelessnetwork <interface> <SSID>"
    fi

    # 8.3 Listening ports / exposed services
    local listening_ports
    listening_ports=$(lsof -iTCP -sTCP:LISTEN -P -n 2>/dev/null | grep -v "^COMMAND" | awk '{print $1 ":" $9}' | sort -u || echo "")
    if [ -n "$listening_ports" ]; then
        local port_count
        port_count=$(echo "$listening_ports" | wc -l | tr -d ' ')
        local port_list
        port_list=$(echo "$listening_ports" | tr '\n' ', ' | sed 's/,$//')
        if [ "$port_count" -gt 5 ]; then
            add_result "$cat" "Listening TCP Services" "WARN" \
                "${port_count} TCP services are listening: ${port_list}" \
                "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-3.3" \
                "Review all listening services and disable unnecessary ones."
        else
            add_result "$cat" "Listening TCP Services" "INFO" \
                "${port_count} TCP service(s) listening: ${port_list}" \
                "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-3.3" ""
        fi
    else
        add_result "$cat" "Listening TCP Services" "PASS" \
            "No TCP services appear to be listening." \
            "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-3.3" ""
    fi

    # 8.4 UDP listeners
    local udp_listeners
    udp_listeners=$(lsof -iUDP -P -n 2>/dev/null | grep -v "^COMMAND" | awk '{print $1 ":" $9}' | sort -u | head -20 || echo "")
    if [ -n "$udp_listeners" ]; then
        local udp_count
        udp_count=$(echo "$udp_listeners" | wc -l | tr -d ' ')
        add_result "$cat" "UDP Services" "INFO" \
            "${udp_count} UDP service(s) detected." \
            "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1" \
            "Review UDP listeners for unnecessary services."
    fi

    # 8.5 VPN configuration
    local vpn_configs
    vpn_configs=$(scutil --nc list 2>/dev/null || echo "")
    if [ -n "$vpn_configs" ] && echo "$vpn_configs" | grep -q "VPN\|IPSec\|IKEv2\|L2TP"; then
        add_result "$cat" "VPN Configuration" "INFO" \
            "VPN configuration(s) detected. Verify connections are used when accessing corporate resources." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.7" ""
    else
        add_result "$cat" "VPN Configuration" "WARN" \
            "No VPN configurations detected." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.7" \
            "Configure a VPN for secure remote access to corporate resources."
    fi

    # 8.6 DNS configuration
    local dns_servers
    dns_servers=$(scutil --dns 2>/dev/null | grep "nameserver\[" | awk '{print $3}' | sort -u | tr '\n' ', ' | sed 's/,$//' || echo "Unknown")
    add_result "$cat" "DNS Servers" "INFO" \
        "Configured DNS servers: ${dns_servers}" \
        "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" \
        "Consider using secure DNS (DoH/DoT) or corporate DNS servers."

    # 8.7 Proxy configuration
    local http_proxy
    http_proxy=$(networksetup -getwebproxy "Wi-Fi" 2>/dev/null | grep "Enabled: Yes" || echo "")
    local https_proxy
    https_proxy=$(networksetup -getsecurewebproxy "Wi-Fi" 2>/dev/null | grep "Enabled: Yes" || echo "")
    if [ -n "$http_proxy" ] || [ -n "$https_proxy" ]; then
        add_result "$cat" "Web Proxy Configured" "INFO" \
            "Web proxy is configured on the Wi-Fi interface." \
            "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" ""
    else
        add_result "$cat" "Web Proxy Configured" "INFO" \
            "No web proxy is configured on the primary interface." \
            "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" ""
    fi

    # 8.8 Bluetooth status
    local bt_power
    bt_power=$(defaults read /Library/Preferences/com.apple.Bluetooth ControllerPowerState 2>/dev/null || echo "unknown")
    if [ "$bt_power" = "0" ]; then
        add_result "$cat" "Bluetooth Disabled" "PASS" \
            "Bluetooth is turned off." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.5" ""
    else
        add_result "$cat" "Bluetooth Disabled" "INFO" \
            "Bluetooth is enabled. Ensure Bluetooth is only active when needed." \
            "CE-SC, ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CIS-4.5" \
            "Disable Bluetooth when not in use to reduce attack surface."
    fi

    # 8.9 Bonjour / mDNS
    local bonjour
    bonjour=$(defaults read /Library/Preferences/com.apple.mDNSResponder.plist NoMulticastAdvertisements 2>/dev/null || echo "0")
    if [ "$bonjour" = "1" ]; then
        add_result "$cat" "Bonjour Multicast Advertising" "PASS" \
            "Bonjour multicast advertising is disabled." \
            "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" ""
    else
        add_result "$cat" "Bonjour Multicast Advertising" "INFO" \
            "Bonjour multicast advertising is enabled (default). Service discovery visible on network." \
            "ISO27001-A.13.1, CMMC-SC.L2-3.13.1" \
            "Disable if not needed: defaults write /Library/Preferences/com.apple.mDNSResponder.plist NoMulticastAdvertisements -bool true"
    fi

    # 8.10 Network interfaces
    local interfaces
    interfaces=$(ifconfig -l 2>/dev/null || echo "")
    add_result "$cat" "Network Interfaces" "INFO" \
        "Active interfaces: ${interfaces}" \
        "ISO27001-A.13.1" ""

    # 8.11 PF Firewall rules
    local pf_enabled
    pf_enabled=$(pfctl -s info 2>/dev/null | grep -i "Status:" | awk '{print $2}' || echo "Unknown")
    if echo "$pf_enabled" | grep -qi "Enabled"; then
        add_result "$cat" "PF Packet Filter Firewall" "PASS" \
            "PF (packet filter) firewall is enabled." \
            "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1" ""
    else
        add_result "$cat" "PF Packet Filter Firewall" "INFO" \
            "PF (packet filter) firewall status: ${pf_enabled}. The Application Firewall is the primary macOS firewall." \
            "CE-FW, ISO27001-A.13.1, CMMC-SC.L2-3.13.1" ""
    fi
}

# ============================================================================
# SECTION 9: Endpoint Protection / Antivirus
# ============================================================================
check_endpoint_protection() {
    local cat="Endpoint Protection"

    # Known AV/EDR product signatures: app name pattern | process name pattern | label/description
    local av_found=0
    local av_list=""

    # 9.1 Check installed AV applications
    local av_apps=""
    local app_name
    while IFS= read -r app_name; do
        [ -z "$app_name" ] && continue
        case "$(echo "$app_name" | tr 'A-Z' 'a-z')" in
            *defender*|*sentinel*|*crowdstrike*|*falcon*|*sophos*|*norton*|*kaspersky*|*trend*micro*|*eset*|*bitdefender*|*avast*|*avg*|*carbon*black*|*cylance*|*webroot*|*intego*|*clamxav*|*symantec*|*malwarebytes*|*virus*barrier*|*panda*|*mcafee*|*f-secure*|*fsecure*)
                av_found=$((av_found + 1))
                av_apps="${av_apps}${app_name}, "
                ;;
        esac
    done <<< "$(ls /Applications/ 2>/dev/null)"

    # Also check /Applications subfolders (some install into subdirs)
    while IFS= read -r app_name; do
        [ -z "$app_name" ] && continue
        case "$(echo "$app_name" | tr 'A-Z' 'a-z')" in
            *defender*|*sentinel*|*crowdstrike*|*falcon*|*sophos*|*norton*|*kaspersky*|*trend*micro*|*eset*|*bitdefender*|*avast*|*avg*|*carbon*black*|*cylance*|*webroot*|*intego*|*clamxav*|*symantec*|*malwarebytes*|*virus*barrier*|*panda*|*mcafee*|*f-secure*|*fsecure*)
                # Avoid double-counting
                if ! echo "$av_apps" | grep -qi "$app_name"; then
                    av_found=$((av_found + 1))
                    av_apps="${av_apps}${app_name}, "
                fi
                ;;
        esac
    done <<< "$(find /Applications -maxdepth 2 -name "*.app" -type d 2>/dev/null | xargs -I{} basename "{}")"

    av_apps=$(echo "$av_apps" | sed 's/, $//')

    # 9.2 Check running AV/EDR processes
    local av_procs=""
    local proc_line
    while IFS= read -r proc_line; do
        [ -z "$proc_line" ] && continue
        av_procs="${av_procs}${proc_line}, "
    done <<< "$(ps -eo comm 2>/dev/null | grep -iE 'falcon|sentinel|defender|sophos|norton|kaspersky|trendmicro|eset|bitdefender|avast|avg|carbonblack|cylance|webroot|intego|clam|symantec|malwarebytes|mcafee|fsecure' | grep -v grep | sort -u)"
    av_procs=$(echo "$av_procs" | sed 's/, $//')

    if [ "$av_found" -gt 0 ] || [ -n "$av_procs" ]; then
        local detail_msg="Endpoint protection detected."
        if [ -n "$av_apps" ]; then
            detail_msg="${detail_msg} Applications: ${av_apps}."
        fi
        if [ -n "$av_procs" ]; then
            detail_msg="${detail_msg} Running processes: ${av_procs}."
        fi
        add_result "$cat" "Antivirus / EDR Installed" "PASS" \
            "$detail_msg" \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2, CIS-6.2, NIST-SI-3" ""
    else
        add_result "$cat" "Antivirus / EDR Installed" "FAIL" \
            "No third-party antivirus or EDR product detected. Only Apple XProtect is present." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2, CIS-6.2, NIST-SI-3" \
            "Install an enterprise AV/EDR solution (e.g., CrowdStrike, SentinelOne, Microsoft Defender, Sophos)."
    fi

    # 9.3 XProtect status (Apple built-in)
    local xprotect_running
    xprotect_running=$(launchctl list 2>/dev/null | grep -c "com.apple.XProtect\|com.apple.xprotect" || true)
    if [ "$xprotect_running" -gt 0 ]; then
        add_result "$cat" "Apple XProtect Active" "PASS" \
            "Apple XProtect services are running." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
    else
        add_result "$cat" "Apple XProtect Active" "INFO" \
            "XProtect launch daemons not found in launchctl. May still be active at system level." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
    fi

    # 9.4 XProtect Remediator (MRT replacement on newer macOS)
    if [ -d "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS" ]; then
        local xpr_version
        xpr_version=$(defaults read "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        add_result "$cat" "XProtect Remediator" "PASS" \
            "XProtect Remediator is installed (version: ${xpr_version})." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
    else
        add_result "$cat" "XProtect Remediator" "INFO" \
            "XProtect Remediator not found at expected path." \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
    fi

    # 9.5 macOS Endpoint Security framework (endpointsecurityd)
    local es_running
    es_running=$(ps -eo comm 2>/dev/null | grep -c "endpointsecurityd" || true)
    if [ "$es_running" -gt 0 ]; then
        add_result "$cat" "Endpoint Security Framework" "PASS" \
            "macOS Endpoint Security daemon (endpointsecurityd) is running." \
            "ISO27001-A.12.2, CMMC-SI.L2-3.14.6" ""
    else
        add_result "$cat" "Endpoint Security Framework" "INFO" \
            "endpointsecurityd not detected in process list." \
            "ISO27001-A.12.2, CMMC-SI.L2-3.14.6" ""
    fi

    # 9.6 Full Disk Access for AV (TCC check)
    local fda_apps
    fda_apps=$(sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" \
        "SELECT client FROM access WHERE service='kTCCServiceSystemPolicyAllFiles' AND allowed=1;" 2>/dev/null || echo "")
    if [ -n "$fda_apps" ]; then
        local fda_list
        fda_list=$(echo "$fda_apps" | tr '\n' ', ' | sed 's/,$//')
        add_result "$cat" "Full Disk Access Grants" "INFO" \
            "Apps with Full Disk Access: ${fda_list}" \
            "ISO27001-A.9.4, CMMC-AC.L2-3.1.5" \
            "Review Full Disk Access list. Ensure AV/EDR has FDA for proper scanning."
    else
        add_result "$cat" "Full Disk Access Grants" "INFO" \
            "Could not query TCC database for Full Disk Access grants (may require elevated privileges)." \
            "ISO27001-A.9.4, CMMC-AC.L2-3.1.5" ""
    fi

    # 9.7 Real-time protection check (Defender specific)
    if [ -f "/usr/local/bin/mdatp" ]; then
        local mdatp_health
        mdatp_health=$(/usr/local/bin/mdatp health 2>/dev/null | head -5 || echo "")
        local rt_protection
        rt_protection=$(echo "$mdatp_health" | grep -i "real_time_protection_enabled" | awk '{print $NF}' || echo "unknown")
        if [ "$rt_protection" = "true" ]; then
            add_result "$cat" "Microsoft Defender Real-Time Protection" "PASS" \
                "Microsoft Defender real-time protection is enabled." \
                "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
        elif [ "$rt_protection" = "false" ]; then
            add_result "$cat" "Microsoft Defender Real-Time Protection" "FAIL" \
                "Microsoft Defender real-time protection is DISABLED." \
                "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" \
                "Enable real-time protection via MDM policy or mdatp command."
        else
            add_result "$cat" "Microsoft Defender Real-Time Protection" "INFO" \
                "Could not determine Defender real-time protection status." \
                "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
        fi

        local defs_updated
        defs_updated=$(echo "$mdatp_health" | grep -i "definitions_updated" | awk '{print $NF}' || echo "unknown")
        add_result "$cat" "Microsoft Defender Definitions" "INFO" \
            "Definitions last updated: ${defs_updated}" \
            "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" \
            "Ensure AV definitions are updated at least daily."
    fi

    # 9.8 CrowdStrike Falcon check
    if [ -f "/Applications/Falcon.app/Contents/Info.plist" ] || [ -d "/Library/CS" ]; then
        local falcon_running
        falcon_running=$(ps -eo comm 2>/dev/null | grep -ci "falcon" || true)
        if [ "$falcon_running" -gt 0 ]; then
            add_result "$cat" "CrowdStrike Falcon Agent" "PASS" \
                "CrowdStrike Falcon agent is installed and running." \
                "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
        else
            add_result "$cat" "CrowdStrike Falcon Agent" "WARN" \
                "CrowdStrike Falcon appears installed but agent process not detected." \
                "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" \
                "Verify CrowdStrike Falcon sensor is running."
        fi
    fi

    # 9.9 SentinelOne check
    if [ -d "/Library/Sentinel" ] || [ -f "/usr/local/bin/sentinelctl" ]; then
        local s1_running
        s1_running=$(ps -eo comm 2>/dev/null | grep -ci "sentinel" || true)
        if [ "$s1_running" -gt 0 ]; then
            add_result "$cat" "SentinelOne Agent" "PASS" \
                "SentinelOne agent is installed and running." \
                "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" ""
        else
            add_result "$cat" "SentinelOne Agent" "WARN" \
                "SentinelOne appears installed but agent process not detected." \
                "CE-SC, ISO27001-A.12.2, CMMC-SI.L2-3.14.2" \
                "Verify SentinelOne agent is running."
        fi
    fi
}

# ============================================================================
# SECTION 10: Browsers & Extensions
# ============================================================================
check_browsers() {
    local cat="Browsers & Extensions"

    # Helper to resolve Chrome-based extension names from manifest.json
    resolve_chromium_extensions() {
        local extensions_dir="$1"
        local browser_name="$2"
        local ext_count=0
        local ext_list=""

        if [ ! -d "$extensions_dir" ]; then
            return
        fi

        local ext_id
        for ext_path in "${extensions_dir}"/*/; do
            ext_id=$(basename "$ext_path")
            [ "$ext_id" = "*" ] && continue
            local ver_dir
            ver_dir=$(ls -1d "${ext_path}"*/ 2>/dev/null | tail -1)
            if [ -n "$ver_dir" ] && [ -f "${ver_dir}manifest.json" ]; then
                local ename
                ename=$(python3 -c "
import json, os, re, sys
try:
    m = json.load(open('${ver_dir}manifest.json'))
    name = m.get('name','Unknown')
    if name.startswith('__MSG_'):
        key = re.search(r'__MSG_(.+)__', name)
        if key:
            for loc in ['en', 'en_US', 'en_GB']:
                lpath = '${ver_dir}_locales/' + loc + '/messages.json'
                if os.path.exists(lpath):
                    msgs = json.load(open(lpath))
                    for k,v in msgs.items():
                        if k.lower() == key.group(1).lower():
                            name = v.get('message', name)
                            break
                    break
    ver = m.get('version','?')
    print(name + ' (v' + ver + ')')
except:
    print('Unknown')
" 2>/dev/null || echo "Unknown")
                ext_count=$((ext_count + 1))
                ext_list="${ext_list}${ename}, "
            fi
        done

        ext_list=$(echo "$ext_list" | sed 's/, $//')

        if [ "$ext_count" -gt 0 ]; then
            add_result "$cat" "${browser_name} Extensions (${ext_count})" "INFO" \
                "${ext_count} extension(s) installed: ${ext_list}" \
                "ISO27001-A.12.6, CMMC-CM.L2-3.4.8, CIS-6.3" \
                "Review all extensions. Remove unused or untrusted extensions. Enforce extension allowlists via MDM."
        else
            add_result "$cat" "${browser_name} Extensions" "INFO" \
                "No extensions found or extension directory is empty." \
                "ISO27001-A.12.6, CMMC-CM.L2-3.4.8" ""
        fi
    }

    # ---- 10.1 Enumerate installed browsers ----
    local browsers_found=""
    local browser_count=0

    # Safari (always present)
    if [ -d "/Applications/Safari.app" ]; then
        local safari_ver
        safari_ver=$(defaults read /Applications/Safari.app/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        browsers_found="${browsers_found}Safari v${safari_ver}, "
        browser_count=$((browser_count + 1))
    fi

    # Google Chrome
    if [ -d "/Applications/Google Chrome.app" ]; then
        local chrome_ver
        chrome_ver=$(defaults read "/Applications/Google Chrome.app/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        browsers_found="${browsers_found}Google Chrome v${chrome_ver}, "
        browser_count=$((browser_count + 1))
    fi

    # Firefox
    if [ -d "/Applications/Firefox.app" ]; then
        local ff_ver
        ff_ver=$(defaults read /Applications/Firefox.app/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        browsers_found="${browsers_found}Firefox v${ff_ver}, "
        browser_count=$((browser_count + 1))
    fi

    # Microsoft Edge
    if [ -d "/Applications/Microsoft Edge.app" ]; then
        local edge_ver
        edge_ver=$(defaults read "/Applications/Microsoft Edge.app/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        browsers_found="${browsers_found}Microsoft Edge v${edge_ver}, "
        browser_count=$((browser_count + 1))
    fi

    # Brave
    if [ -d "/Applications/Brave Browser.app" ]; then
        local brave_ver
        brave_ver=$(defaults read "/Applications/Brave Browser.app/Contents/Info.plist" CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        browsers_found="${browsers_found}Brave v${brave_ver}, "
        browser_count=$((browser_count + 1))
    fi

    # Arc
    if [ -d "/Applications/Arc.app" ]; then
        local arc_ver
        arc_ver=$(defaults read /Applications/Arc.app/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        browsers_found="${browsers_found}Arc v${arc_ver}, "
        browser_count=$((browser_count + 1))
    fi

    # Opera
    if [ -d "/Applications/Opera.app" ]; then
        local opera_ver
        opera_ver=$(defaults read /Applications/Opera.app/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        browsers_found="${browsers_found}Opera v${opera_ver}, "
        browser_count=$((browser_count + 1))
    fi

    # Vivaldi
    if [ -d "/Applications/Vivaldi.app" ]; then
        local vivaldi_ver
        vivaldi_ver=$(defaults read /Applications/Vivaldi.app/Contents/Info.plist CFBundleShortVersionString 2>/dev/null || echo "Unknown")
        browsers_found="${browsers_found}Vivaldi v${vivaldi_ver}, "
        browser_count=$((browser_count + 1))
    fi

    # Tor Browser
    if [ -d "/Applications/Tor Browser.app" ]; then
        browsers_found="${browsers_found}Tor Browser, "
        browser_count=$((browser_count + 1))
        add_result "$cat" "Tor Browser Installed" "WARN" \
            "Tor Browser is installed. This may bypass network monitoring and content filtering." \
            "ISO27001-A.13.1, CMMC-SC.L2-3.13.1, CE-SC" \
            "Review whether Tor Browser is approved for use. May violate acceptable use policies."
    fi

    browsers_found=$(echo "$browsers_found" | sed 's/, $//')

    add_result "$cat" "Installed Browsers (${browser_count})" "INFO" \
        "Browsers found: ${browsers_found}" \
        "ISO27001-A.12.6, CMMC-CM.L2-3.4.8, CIS-6.3" \
        "Maintain an approved browser list. Ensure all browsers are kept up to date."

    # Warn if many browsers installed
    if [ "$browser_count" -gt 3 ]; then
        add_result "$cat" "Browser Count" "WARN" \
            "${browser_count} browsers installed. Multiple browsers increase attack surface and complicate policy enforcement." \
            "ISO27001-A.12.6, CMMC-CM.L2-3.4.8" \
            "Reduce to approved browsers only. More browsers means more patching and policy gaps."
    fi

    # ---- 10.2 Safari Extensions ----
    local safari_exts=""
    local safari_ext_count=0
    local sext
    while IFS= read -r sext; do
        [ -z "$sext" ] && continue
        # Filter to meaningful extensions (skip Apple system ones)
        case "$sext" in
            *com.apple.*) continue ;;
        esac
        safari_ext_count=$((safari_ext_count + 1))
        safari_exts="${safari_exts}${sext}, "
    done <<< "$(pluginkit -mA 2>/dev/null | grep -i safari | sed 's/^[[:space:]]*[+\-]*[[:space:]]*//' || echo "")"

    if [ "$safari_ext_count" -gt 0 ]; then
        safari_exts=$(echo "$safari_exts" | sed 's/, $//')
        add_result "$cat" "Safari Extensions (${safari_ext_count})" "INFO" \
            "${safari_ext_count} third-party Safari extension(s): ${safari_exts}" \
            "ISO27001-A.12.6, CMMC-CM.L2-3.4.8, CIS-6.3" \
            "Review Safari extensions. Remove unused or untrusted extensions."
    else
        add_result "$cat" "Safari Extensions" "INFO" \
            "No third-party Safari extensions detected." \
            "ISO27001-A.12.6, CMMC-CM.L2-3.4.8" ""
    fi

    # ---- 10.3 Chrome Extensions ----
    if [ -d "/Applications/Google Chrome.app" ]; then
        resolve_chromium_extensions \
            "$HOME/Library/Application Support/Google/Chrome/Default/Extensions" \
            "Google Chrome"
    fi

    # ---- 10.4 Brave Extensions ----
    if [ -d "/Applications/Brave Browser.app" ]; then
        resolve_chromium_extensions \
            "$HOME/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions" \
            "Brave"
    fi

    # ---- 10.5 Edge Extensions ----
    if [ -d "/Applications/Microsoft Edge.app" ]; then
        resolve_chromium_extensions \
            "$HOME/Library/Application Support/Microsoft Edge/Default/Extensions" \
            "Microsoft Edge"
    fi

    # ---- 10.6 Firefox Extensions ----
    if [ -d "/Applications/Firefox.app" ]; then
        local ff_ext_total=0
        local ff_ext_list=""
        local profile_dir
        for profile_dir in "$HOME/Library/Application Support/Firefox/Profiles/"*/; do
            [ ! -d "$profile_dir" ] && continue
            if [ -f "${profile_dir}extensions.json" ]; then
                local profile_name
                profile_name=$(basename "$profile_dir")
                local ff_result
                ff_result=$(python3 -c "
import json, sys
try:
    d = json.load(open('${profile_dir}extensions.json'))
    exts = []
    for a in d.get('addons', []):
        if a.get('type') == 'extension' and a.get('location') in ['app-profile', None]:
            name = a.get('defaultLocale',{}).get('name', a.get('id','Unknown'))
            ver = a.get('version','?')
            active = a.get('active', False)
            exts.append(name + ' (v' + ver + ', ' + ('active' if active else 'disabled') + ')')
    print(str(len(exts)) + '|' + ', '.join(exts))
except:
    print('0|')
" 2>/dev/null || echo "0|")
                local ff_count
                ff_count=$(echo "$ff_result" | cut -d'|' -f1)
                local ff_names
                ff_names=$(echo "$ff_result" | cut -d'|' -f2-)
                ff_ext_total=$((ff_ext_total + ff_count))
                if [ -n "$ff_names" ]; then
                    ff_ext_list="${ff_ext_list}[${profile_name}] ${ff_names}, "
                fi
            fi
        done

        ff_ext_list=$(echo "$ff_ext_list" | sed 's/, $//')

        if [ "$ff_ext_total" -gt 0 ]; then
            add_result "$cat" "Firefox Extensions (${ff_ext_total})" "INFO" \
                "${ff_ext_total} extension(s): ${ff_ext_list}" \
                "ISO27001-A.12.6, CMMC-CM.L2-3.4.8, CIS-6.3" \
                "Review all Firefox extensions. Remove unused or untrusted extensions. Enforce extension policies via MDM."
        else
            add_result "$cat" "Firefox Extensions" "INFO" \
                "No Firefox extensions found." \
                "ISO27001-A.12.6, CMMC-CM.L2-3.4.8" ""
        fi
    fi

    # ---- 10.7 Browser managed by MDM / enterprise policy ----
    local chrome_managed=0
    if [ -f "/Library/Managed Preferences/com.google.Chrome.plist" ] || \
       [ -d "/Library/Managed Preferences/${CURRENT_USER}/com.google.Chrome.plist" ] 2>/dev/null; then
        chrome_managed=1
        add_result "$cat" "Chrome Managed by Policy" "PASS" \
            "Google Chrome is managed by enterprise/MDM policy." \
            "ISO27001-A.12.6, CMMC-CM.L2-3.4.1" ""
    elif [ -d "/Applications/Google Chrome.app" ]; then
        add_result "$cat" "Chrome Managed by Policy" "WARN" \
            "Google Chrome does not appear to be managed by enterprise policy." \
            "ISO27001-A.12.6, CMMC-CM.L2-3.4.1" \
            "Deploy Chrome management via MDM to enforce extension allowlists, safe browsing, and update policies."
    fi

    if [ -f "/Library/Managed Preferences/com.apple.Safari.plist" ] || \
       [ -f "/Library/Managed Preferences/${CURRENT_USER}/com.apple.Safari.plist" ] 2>/dev/null; then
        add_result "$cat" "Safari Managed by Policy" "PASS" \
            "Safari is managed by enterprise/MDM policy." \
            "ISO27001-A.12.6, CMMC-CM.L2-3.4.1" ""
    else
        add_result "$cat" "Safari Managed by Policy" "WARN" \
            "Safari does not appear to be managed by enterprise policy." \
            "ISO27001-A.12.6, CMMC-CM.L2-3.4.1" \
            "Deploy Safari management via MDM for extension control and security settings."
    fi

    # ---- 10.8 Default browser ----
    local default_browser
    default_browser=$(python3 -c "
from LaunchServices import LSCopyDefaultHandlerForURLScheme
from Foundation import NSString
handler = LSCopyDefaultHandlerForURLScheme(NSString.stringWithString_('https'))
print(handler if handler else 'Unknown')
" 2>/dev/null || echo "Unknown")
    add_result "$cat" "Default Browser" "INFO" \
        "Default browser handler: ${default_browser}" \
        "ISO27001-A.12.6, CMMC-CM.L2-3.4.8" ""
}

# ============================================================================
# Generate HTML Report
# ============================================================================
# Generate a single framework compliance card
# Args: display_name fw_key description
generate_fw_card() {
    local name="$1" key="$2" desc="$3"
    local p f w i t
    eval "p=\${FW_${key}_PASS}"
    eval "f=\${FW_${key}_FAIL}"
    eval "w=\${FW_${key}_WARN}"
    eval "i=\${FW_${key}_INFO}"
    eval "t=\${FW_${key}_TOTAL}"

    # Skip if no checks mapped
    if [ "$t" -eq 0 ]; then return; fi

    local assessed=$((t - i))
    local pct=0
    if [ "$assessed" -gt 0 ]; then
        pct=$(( (p * 100) / assessed ))
    fi

    local pct_class="high"
    if [ "$pct" -lt 50 ]; then pct_class="low"
    elif [ "$pct" -lt 80 ]; then pct_class="mid"
    fi

    local verdict_class="compliant" verdict_text="Compliant"
    if [ "$f" -gt 0 ]; then
        verdict_class="non-compliant"
        verdict_text="Non-Compliant (${f} failed)"
    elif [ "$w" -gt 0 ]; then
        verdict_class="partial"
        verdict_text="Partially Compliant (${w} warnings)"
    fi

    # Bar segment widths
    local bp=0 bw=0 bf=0 bi=0
    if [ "$t" -gt 0 ]; then
        bp=$(( (p * 100) / t ))
        bw=$(( (w * 100) / t ))
        bf=$(( (f * 100) / t ))
        bi=$(( 100 - bp - bw - bf ))
    fi

    cat << FWCARD
    <div class="fw-card">
        <div class="fw-card-header">
            <h3>${name}</h3>
            <span class="fw-pct ${pct_class}">${pct}%</span>
        </div>
        <div class="fw-card-bar">
            <div class="seg pass" style="width:${bp}%"></div>
            <div class="seg warn" style="width:${bw}%"></div>
            <div class="seg fail" style="width:${bf}%"></div>
            <div class="seg info" style="width:${bi}%"></div>
        </div>
        <div class="fw-card-stats">
            <span><span class="dot pass"></span> ${p} Pass</span>
            <span><span class="dot fail"></span> ${f} Fail</span>
            <span><span class="dot warn"></span> ${w} Warn</span>
            <span><span class="dot info"></span> ${i} Info</span>
            <span>| ${t} total checks</span>
        </div>
        <div class="compliance-label">${desc}</div>
        <div class="verdict ${verdict_class}">${verdict_text}</div>
    </div>
FWCARD
}

generate_report() {
    cat > "$REPORT_FILE" << 'HTMLHEADER'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MacSecAudit Report</title>
<style>
:root {
    --pass: #10b981; --fail: #ef4444; --warn: #f59e0b; --info: #3b82f6;
    --bg: #0f172a; --surface: #1e293b; --surface2: #334155;
    --text: #e2e8f0; --text-muted: #94a3b8; --border: #475569;
    --accent: #6366f1;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
    font-family: -apple-system, BlinkMacSystemFont, 'SF Pro Display', 'Segoe UI', system-ui, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.6;
}
.container { max-width: 1400px; margin: 0 auto; padding: 24px; }
header {
    background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
    border: 1px solid var(--border); border-radius: 16px;
    padding: 40px; margin-bottom: 24px;
}
header h1 {
    font-size: 2.2rem; font-weight: 700; margin-bottom: 8px;
    background: linear-gradient(135deg, #818cf8, #6366f1, #4f46e5);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
}
header .subtitle { color: var(--text-muted); font-size: 1rem; }
.meta-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px; margin-top: 24px;
}
.meta-item {
    background: var(--surface2); border-radius: 8px; padding: 12px 16px;
}
.meta-item .label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }
.meta-item .value { font-size: 0.95rem; font-weight: 600; margin-top: 2px; }

/* Score cards */
.score-section {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 16px; margin-bottom: 24px;
}
.score-card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 24px; text-align: center;
}
.score-card .number { font-size: 2.5rem; font-weight: 800; }
.score-card .label { font-size: 0.85rem; color: var(--text-muted); margin-top: 4px; }
.score-card.pass .number { color: var(--pass); }
.score-card.fail .number { color: var(--fail); }
.score-card.warn .number { color: var(--warn); }
.score-card.info .number { color: var(--info); }
.score-card.total .number { color: var(--accent); }

/* Compliance gauge */
.gauge-section {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 24px; margin-bottom: 24px;
}
.gauge-bar-container {
    background: var(--surface2); border-radius: 99px; height: 32px;
    overflow: hidden; margin-top: 16px; display: flex;
}
.gauge-segment { height: 100%; transition: width 0.5s ease; }
.gauge-segment.pass { background: var(--pass); }
.gauge-segment.warn { background: var(--warn); }
.gauge-segment.fail { background: var(--fail); }
.gauge-segment.info { background: var(--info); }
.gauge-labels { display: flex; justify-content: space-between; margin-top: 8px; font-size: 0.8rem; color: var(--text-muted); }

/* Framework legend */
.framework-section {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 24px; margin-bottom: 24px;
}
.framework-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 12px; margin-top: 12px;
}
.fw-item { display: flex; gap: 8px; align-items: flex-start; font-size: 0.85rem; }
.fw-tag {
    background: var(--accent); color: #fff; border-radius: 4px;
    padding: 2px 8px; font-size: 0.7rem; font-weight: 700;
    white-space: nowrap; flex-shrink: 0;
}

/* Framework compliance section */
.fw-compliance {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 24px; margin-bottom: 24px;
}
.fw-compliance h2 { margin-bottom: 16px; font-size: 1.2rem; }
.fw-compliance-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
    gap: 16px;
}
.fw-card {
    background: var(--surface2); border: 1px solid var(--border);
    border-radius: 10px; padding: 20px; position: relative; overflow: hidden;
}
.fw-card-header {
    display: flex; justify-content: space-between; align-items: center;
    margin-bottom: 12px;
}
.fw-card-header h3 { font-size: 0.95rem; font-weight: 700; }
.fw-card-header .fw-pct {
    font-size: 1.6rem; font-weight: 800;
}
.fw-pct.high { color: var(--pass); }
.fw-pct.mid { color: var(--warn); }
.fw-pct.low { color: var(--fail); }
.fw-card-bar {
    background: var(--bg); border-radius: 99px; height: 10px;
    overflow: hidden; display: flex; margin-bottom: 12px;
}
.fw-card-bar .seg { height: 100%; }
.fw-card-bar .seg.pass { background: var(--pass); }
.fw-card-bar .seg.warn { background: var(--warn); }
.fw-card-bar .seg.fail { background: var(--fail); }
.fw-card-bar .seg.info { background: var(--info); }
.fw-card-stats {
    display: flex; gap: 12px; font-size: 0.75rem; color: var(--text-muted); flex-wrap: wrap;
}
.fw-card-stats span { display: flex; align-items: center; gap: 4px; }
.fw-card-stats .dot {
    width: 8px; height: 8px; border-radius: 50%; display: inline-block; flex-shrink: 0;
}
.fw-card-stats .dot.pass { background: var(--pass); }
.fw-card-stats .dot.fail { background: var(--fail); }
.fw-card-stats .dot.warn { background: var(--warn); }
.fw-card-stats .dot.info { background: var(--info); }
.fw-card .compliance-label {
    font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.08em;
    color: var(--text-muted); margin-top: 8px;
}
.fw-card .verdict {
    font-size: 0.8rem; font-weight: 600; margin-top: 4px;
}
.verdict.compliant { color: var(--pass); }
.verdict.partial { color: var(--warn); }
.verdict.non-compliant { color: var(--fail); }

/* Controls */
.controls {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px 24px; margin-bottom: 24px;
    display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
}
.controls label { font-size: 0.85rem; color: var(--text-muted); }
.controls select, .controls input {
    background: var(--surface2); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 6px 12px; font-size: 0.85rem;
}
.controls button {
    background: var(--accent); color: #fff; border: none; border-radius: 6px;
    padding: 6px 16px; font-size: 0.85rem; cursor: pointer; font-weight: 600;
}
.controls button:hover { opacity: 0.9; }

/* Results table */
.results-section {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 12px; margin-bottom: 24px; overflow: hidden;
}
.results-section h2 { padding: 20px 24px 0; font-size: 1.2rem; }
.table-scroll {
    overflow-x: auto; overflow-y: visible; width: 100%;
    scrollbar-color: var(--border) var(--surface2);
}
.table-scroll::-webkit-scrollbar { height: 10px; }
.table-scroll::-webkit-scrollbar-track { background: var(--surface2); }
.table-scroll::-webkit-scrollbar-thumb {
    background: var(--border); border-radius: 5px;
}
.table-scroll::-webkit-scrollbar-thumb:hover { background: var(--accent); }
table { border-collapse: collapse; font-size: 0.85rem; min-width: 1100px; width: 100%; table-layout: fixed; }
thead th {
    background: var(--surface2); padding: 12px 16px;
    text-align: left; font-weight: 600; color: var(--text-muted);
    text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em;
    border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 10;
    overflow: hidden; text-overflow: ellipsis;
    position: relative; user-select: none;
}
thead th .resize-handle {
    position: absolute; right: 0; top: 0; bottom: 0; width: 5px;
    cursor: col-resize; background: transparent; z-index: 20;
}
thead th .resize-handle:hover,
thead th .resize-handle.active { background: var(--accent); }
tbody td {
    padding: 12px 16px; border-bottom: 1px solid var(--border);
    vertical-align: top; overflow: hidden; text-overflow: ellipsis;
}
tbody tr:hover { background: rgba(99, 102, 241, 0.05); }
.badge {
    display: inline-block; padding: 2px 10px; border-radius: 99px;
    font-size: 0.7rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em;
}
.badge-pass { background: rgba(16,185,129,0.15); color: var(--pass); }
.badge-fail { background: rgba(239,68,68,0.15); color: var(--fail); }
.badge-warn { background: rgba(245,158,11,0.15); color: var(--warn); }
.badge-info { background: rgba(59,130,246,0.15); color: var(--info); }
td.frameworks {
    font-size: 0.7rem; color: var(--text-muted); word-break: break-word;
}
/* Expand cell on click */
td.expanded { white-space: normal; overflow: visible; text-overflow: unset; max-height: none; }

/* Category sections in table */
.category-header td {
    background: var(--surface2); font-weight: 700; font-size: 0.9rem;
    padding: 10px 16px; color: var(--accent);
}

/* Footer */
footer {
    text-align: center; padding: 24px; color: var(--text-muted);
    font-size: 0.8rem; border-top: 1px solid var(--border); margin-top: 24px;
}
@media print {
    body { background: #fff; color: #000; }
    .controls { display: none; }
    header { border: 2px solid #000; }
    .badge-pass { color: #059669; } .badge-fail { color: #dc2626; }
    .badge-warn { color: #d97706; } .badge-info { color: #2563eb; }
    table { font-size: 0.75rem; }
}
@media (max-width: 768px) {
    .container { padding: 12px; }
    header { padding: 24px; }
    header h1 { font-size: 1.5rem; }
    table { display: block; overflow-x: auto; }
}
</style>
</head>
<body>
<div class="container">
HTMLHEADER

    # Write header section with system info
    cat >> "$REPORT_FILE" << EOF
<header>
    <h1>MacSecAudit Security Report</h1>
    <p class="subtitle">macOS Security Configuration Audit &mdash; Multi-Framework Compliance Assessment</p>
    <div class="meta-grid">
        <div class="meta-item"><div class="label">Hostname</div><div class="value">${HOSTNAME}</div></div>
        <div class="meta-item"><div class="label">macOS Version</div><div class="value">${OS_VERSION} (${BUILD_VERSION})</div></div>
        <div class="meta-item"><div class="label">Hardware</div><div class="value">${HARDWARE_MODEL}</div></div>
        <div class="meta-item"><div class="label">Serial</div><div class="value">${SERIAL}</div></div>
        <div class="meta-item"><div class="label">Audit User</div><div class="value">${CURRENT_USER}</div></div>
        <div class="meta-item"><div class="label">Audit Date</div><div class="value">${AUDIT_DATE}</div></div>
    </div>
</header>
EOF

    # Score cards
    local compliance_pct=0
    local assessed=$((TOTAL_CHECKS - INFO_COUNT))
    if [ "$assessed" -gt 0 ]; then
        compliance_pct=$(( (PASS_COUNT * 100) / assessed ))
    fi

    cat >> "$REPORT_FILE" << EOF
<section class="score-section">
    <div class="score-card total"><div class="number">${TOTAL_CHECKS}</div><div class="label">Total Checks</div></div>
    <div class="score-card pass"><div class="number">${PASS_COUNT}</div><div class="label">Passed</div></div>
    <div class="score-card fail"><div class="number">${FAIL_COUNT}</div><div class="label">Failed</div></div>
    <div class="score-card warn"><div class="number">${WARN_COUNT}</div><div class="label">Warnings</div></div>
    <div class="score-card info"><div class="number">${INFO_COUNT}</div><div class="label">Informational</div></div>
</section>
EOF

    # Gauge bar
    local pass_pct=0 fail_pct=0 warn_pct=0 info_pct=0
    if [ "$TOTAL_CHECKS" -gt 0 ]; then
        pass_pct=$(( (PASS_COUNT * 100) / TOTAL_CHECKS ))
        fail_pct=$(( (FAIL_COUNT * 100) / TOTAL_CHECKS ))
        warn_pct=$(( (WARN_COUNT * 100) / TOTAL_CHECKS ))
        info_pct=$(( 100 - pass_pct - fail_pct - warn_pct ))
    fi

    cat >> "$REPORT_FILE" << EOF
<section class="gauge-section">
    <h2>Compliance Score: ${compliance_pct}% <span style="font-size:0.85rem;color:var(--text-muted)">(${PASS_COUNT} passed of ${assessed} assessed checks, excluding ${INFO_COUNT} informational)</span></h2>
    <div class="gauge-bar-container">
        <div class="gauge-segment pass" style="width:${pass_pct}%"></div>
        <div class="gauge-segment warn" style="width:${warn_pct}%"></div>
        <div class="gauge-segment fail" style="width:${fail_pct}%"></div>
        <div class="gauge-segment info" style="width:${info_pct}%"></div>
    </div>
    <div class="gauge-labels">
        <span>Pass: ${pass_pct}%</span><span>Warn: ${warn_pct}%</span><span>Fail: ${fail_pct}%</span><span>Info: ${info_pct}%</span>
    </div>
</section>
EOF

    # Framework compliance breakdown
    cat >> "$REPORT_FILE" << 'FWCOMPSTART'
<section class="fw-compliance">
    <h2>Framework Compliance Breakdown</h2>
    <div class="fw-compliance-grid">
FWCOMPSTART

    generate_fw_card "Cyber Essentials &mdash; Access Control" "CE_AC" \
        "User access control, authentication, privilege management" >> "$REPORT_FILE"
    generate_fw_card "Cyber Essentials &mdash; Secure Configuration" "CE_SC" \
        "Secure configuration of devices and software" >> "$REPORT_FILE"
    generate_fw_card "Cyber Essentials &mdash; Firewalls" "CE_FW" \
        "Boundary firewalls and internet gateways" >> "$REPORT_FILE"
    generate_fw_card "Cyber Essentials &mdash; Patch Management" "CE_PM" \
        "Security update management for OS and applications" >> "$REPORT_FILE"
    generate_fw_card "Cyber Essentials &mdash; Data Protection" "CE_DP" \
        "Malware protection and data-at-rest encryption" >> "$REPORT_FILE"
    generate_fw_card "ISO 27001:2022" "ISO27001" \
        "Information security management system &mdash; Annex A controls" >> "$REPORT_FILE"
    generate_fw_card "CMMC Level 2" "CMMC" \
        "Cybersecurity Maturity Model Certification &mdash; Level 2 practices" >> "$REPORT_FILE"
    generate_fw_card "NIST SP 800-171" "NIST" \
        "Protecting Controlled Unclassified Information (CUI)" >> "$REPORT_FILE"
    generate_fw_card "CIS macOS Benchmark" "CIS" \
        "Center for Internet Security &mdash; macOS hardening recommendations" >> "$REPORT_FILE"

    cat >> "$REPORT_FILE" << 'FWCOMPEND'
    </div>
</section>
FWCOMPEND

    # Framework legend
    cat >> "$REPORT_FILE" << 'FWSECTION'
<section class="framework-section">
    <h2>Framework Reference Key</h2>
    <div class="framework-grid">
        <div class="fw-item"><span class="fw-tag">CE</span><span>Cyber Essentials (AC=Access Control, SC=Secure Config, FW=Firewalls, PM=Patch Mgmt, DP=Data Protection)</span></div>
        <div class="fw-item"><span class="fw-tag">ISO27001</span><span>ISO/IEC 27001:2022 Annex A controls (A.x.x format)</span></div>
        <div class="fw-item"><span class="fw-tag">CMMC</span><span>CMMC Level 2 practices (domain.level-practice format)</span></div>
        <div class="fw-item"><span class="fw-tag">NIST</span><span>NIST SP 800-171 / 800-53 control families</span></div>
        <div class="fw-item"><span class="fw-tag">CIS</span><span>CIS Apple macOS Benchmark recommendations</span></div>
    </div>
</section>
FWSECTION

    # Controls / filters
    cat >> "$REPORT_FILE" << 'CONTROLS'
<section class="controls" id="filterControls">
    <label>Filter by Status:</label>
    <select id="statusFilter" onchange="filterResults()">
        <option value="all">All</option>
        <option value="FAIL">Failed Only</option>
        <option value="WARN">Warnings Only</option>
        <option value="PASS">Passed Only</option>
        <option value="INFO">Info Only</option>
        <option value="action">Actionable (Fail + Warn)</option>
    </select>
    <label>Filter by Category:</label>
    <select id="categoryFilter" onchange="filterResults()">
        <option value="all">All Categories</option>
        <option value="Identity Management">Identity Management</option>
        <option value="Shared Services">Shared Services</option>
        <option value="Remote Management">Remote Management</option>
        <option value="Disk Encryption">Disk Encryption</option>
        <option value="Patching">Patching</option>
        <option value="OS Security">OS Security</option>
        <option value="iCloud Configuration">iCloud Configuration</option>
        <option value="Network Security">Network Security</option>
        <option value="Endpoint Protection">Endpoint Protection</option>
        <option value="Browsers & Extensions">Browsers & Extensions</option>
    </select>
    <label>Filter by Framework:</label>
    <select id="frameworkFilter" onchange="filterResults()">
        <option value="all">All Frameworks</option>
        <option value="CE-">Cyber Essentials (All)</option>
        <option value="CE-AC">CE - Access Control</option>
        <option value="CE-SC">CE - Secure Config</option>
        <option value="CE-FW">CE - Firewalls</option>
        <option value="CE-PM">CE - Patch Mgmt</option>
        <option value="CE-DP">CE - Data Protection</option>
        <option value="ISO27001">ISO 27001</option>
        <option value="CMMC">CMMC</option>
        <option value="NIST">NIST</option>
        <option value="CIS">CIS macOS</option>
    </select>
    <label>Search:</label>
    <input type="text" id="searchBox" placeholder="Search checks..." oninput="filterResults()">
    <button onclick="window.print()">Print / Export PDF</button>
    <span id="visibleCount" style="font-size:0.8rem;color:var(--text-muted);margin-left:auto;"></span>
</section>
CONTROLS

    # Results table
    cat >> "$REPORT_FILE" << EOF
<section class="results-section">
    <h2>Detailed Findings</h2>
    <div class="table-scroll">
    <table id="resultsTable">
        <colgroup>
            <col style="width:80px; min-width:60px;">
            <col style="width:150px; min-width:100px;">
            <col style="width:220px; min-width:120px;">
            <col style="width:350px; min-width:150px;">
            <col style="width:160px; min-width:80px;">
            <col style="width:300px; min-width:120px;">
        </colgroup>
        <thead>
            <tr>
                <th>Status<span class="resize-handle"></span></th>
                <th>Category<span class="resize-handle"></span></th>
                <th>Check<span class="resize-handle"></span></th>
                <th>Detail<span class="resize-handle"></span></th>
                <th>Frameworks<span class="resize-handle"></span></th>
                <th>Recommendation</th>
            </tr>
        </thead>
        <tbody>
${RESULTS}
        </tbody>
    </table>
    </div>
</section>
EOF

    # Footer and JS
    cat >> "$REPORT_FILE" << 'FOOTER'
<footer>
    <p>MacSecAudit &mdash; macOS Security Configuration Audit Tool</p>
    <p>Frameworks: Cyber Essentials &bull; ISO 27001:2022 &bull; CMMC Level 2 &bull; NIST 800-171 &bull; CIS macOS Benchmark</p>
    <p>This report is a point-in-time assessment. Results should be verified and reviewed by qualified security professionals.</p>
</footer>
</div>

<script>
function filterResults() {
    const status = document.getElementById('statusFilter').value;
    const category = document.getElementById('categoryFilter').value;
    const framework = document.getElementById('frameworkFilter').value;
    const search = document.getElementById('searchBox').value.toLowerCase();
    const rows = document.querySelectorAll('#resultsTable tbody tr');
    let visible = 0;
    rows.forEach(row => {
        const rowStatus = row.getAttribute('data-status');
        const rowCategory = row.getAttribute('data-category');
        const rowText = row.textContent.toLowerCase();
        const fwCell = row.querySelector('td.frameworks');
        const rowFrameworks = fwCell ? fwCell.textContent : '';
        let show = true;
        if (status === 'action') {
            if (rowStatus !== 'FAIL' && rowStatus !== 'WARN') show = false;
        } else if (status !== 'all' && rowStatus !== status) {
            show = false;
        }
        if (category !== 'all' && rowCategory !== category) show = false;
        if (framework !== 'all') {
            if (rowFrameworks.indexOf(framework) === -1) show = false;
        }
        if (search && !rowText.includes(search)) show = false;
        row.style.display = show ? '' : 'none';
        if (show) visible++;
    });
    // Update visible count
    const counter = document.getElementById('visibleCount');
    if (counter) counter.textContent = visible + ' of ' + rows.length + ' checks shown';
}
// Column resize
document.addEventListener('DOMContentLoaded', function() {
    const table = document.getElementById('resultsTable');
    const cols = table.querySelectorAll('colgroup col');
    const headers = table.querySelectorAll('thead th');

    // Set initial col widths from computed header widths
    headers.forEach((th, i) => {
        if (cols[i]) cols[i].style.width = th.offsetWidth + 'px';
    });

    let activeCol = null, startX = 0, startW = 0;

    headers.forEach((th, i) => {
        const handle = th.querySelector('.resize-handle');
        if (!handle) return;
        handle.addEventListener('mousedown', function(e) {
            activeCol = i;
            startX = e.pageX;
            startW = th.offsetWidth;
            handle.classList.add('active');
            document.body.style.cursor = 'col-resize';
            document.body.style.userSelect = 'none';
            e.preventDefault();
        });
    });

    document.addEventListener('mousemove', function(e) {
        if (activeCol === null) return;
        const diff = e.pageX - startX;
        const newW = Math.max(60, startW + diff);
        if (cols[activeCol]) cols[activeCol].style.width = newW + 'px';
    });

    document.addEventListener('mouseup', function() {
        if (activeCol !== null) {
            const handle = headers[activeCol].querySelector('.resize-handle');
            if (handle) handle.classList.remove('active');
            document.body.style.cursor = '';
            document.body.style.userSelect = '';
            activeCol = null;
        }
    });

    // Click cell to expand/collapse long text
    table.querySelector('tbody').addEventListener('click', function(e) {
        const td = e.target.closest('td');
        if (td) td.classList.toggle('expanded');
    });

    // Highlight fail score card
    const failCount = document.querySelectorAll('.badge-fail').length;
    if (failCount > 0) {
        document.querySelectorAll('.score-card.fail')[0].style.borderColor = 'var(--fail)';
    }
});
</script>
</body>
</html>
FOOTER

    echo "$REPORT_FILE"
}

# ============================================================================
# Main Execution
# ============================================================================
main() {
    echo "======================================"
    echo "  MacSecAudit - macOS Security Audit"
    echo "======================================"
    echo ""
    echo "Host:    ${HOSTNAME}"
    echo "macOS:   ${OS_VERSION} (${BUILD_VERSION})"
    echo "User:    ${CURRENT_USER}"
    echo "Date:    ${AUDIT_DATE}"
    echo ""

    echo "[ 1/10] Checking Identity Management..."
    run_check "Identity Management" check_identity_management

    echo "[ 2/10] Checking Shared Services..."
    run_check "Shared Services" check_shared_services

    echo "[ 3/10] Checking Remote Management..."
    run_check "Remote Management" check_remote_management

    echo "[ 4/10] Checking Disk Encryption..."
    run_check "Disk Encryption" check_disk_encryption

    echo "[ 5/10] Checking Patching..."
    run_check "Patching" check_patching

    echo "[ 6/10] Checking OS Security..."
    run_check "OS Security" check_os_security

    echo "[ 7/10] Checking iCloud Configuration..."
    run_check "iCloud" check_icloud

    echo "[ 8/10] Checking Network Security..."
    run_check "Network Security" check_network_security

    echo "[ 9/10] Checking Endpoint Protection..."
    run_check "Endpoint Protection" check_endpoint_protection

    echo "[10/10] Checking Browsers & Extensions..."
    run_check "Browsers" check_browsers

    echo ""
    echo "Generating HTML report..."
    local report_path
    report_path=$(generate_report)

    echo ""
    echo "======================================"
    echo "  Audit Complete"
    echo "======================================"
    echo ""
    echo "Results:  ${PASS_COUNT} Pass | ${FAIL_COUNT} Fail | ${WARN_COUNT} Warn | ${INFO_COUNT} Info"
    echo "Total:    ${TOTAL_CHECKS} checks"
    echo ""
    echo "Report:   ${report_path}"
    echo ""
    echo "Open with: open \"${report_path}\""
}

main "$@"
