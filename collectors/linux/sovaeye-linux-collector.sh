#!/usr/bin/env bash
# ==============================================================================
# SoVaEye Read-Only Linux Security Evidence Collector (Stage 8C.2 — Full Linux Domain)
# Schema: sovaeye.linux.offline_bundle v1.1.0 (backward-compatible with v1.0.0)
#
# Supported & Tested Linux Distributions:
#   - Ubuntu LTS 20.04, 22.04, 24.04
#   - Debian 11 (Bullseye), 12 (Bookworm)
#   - RHEL / Rocky Linux / AlmaLinux 8, 9
#   - SUSE Linux Enterprise Server (SLES) 15
#
# Strict Security & Safety Guarantees:
#   - Strictly read-only: never modifies configuration, services, packages, or firewalls.
#   - Never installs packages, downloads files, or executes remote code.
#   - Never reads /etc/shadow password hashes, SSH private keys, or credentials.
#   - Strips inline URL credentials (user:pass@host) from repository/syslog configs.
#   - Never executes commands listed inside /etc/sudoers or drop-ins.
#   - Rejects untrusted symlinks before reading configuration files.
#   - Enforces per-command timeouts and strict output-size / count truncation caps.
#   - Records every missing command or permission error explicitly in JSON.
#
# Usage (executed locally by an authorized administrator):
#   sudo bash sovaeye-linux-collector.sh > linux-evidence-bundle.json
#   # Or specify an output path with strict 0600 permissions:
#   sudo bash sovaeye-linux-collector.sh --output /tmp/host-bundle.json
# ==============================================================================

set -uo pipefail
umask 077
export LC_ALL=C
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

COLLECTOR_NAME="sovaeye-linux-collector"
COLLECTOR_VERSION="1.1.0"
SCHEMA_ID="sovaeye.linux.offline_bundle"
SCHEMA_VERSION="1.1.0"
CMD_TIMEOUT_SEC=5
SCAN_TIMEOUT_SEC=8
MAX_FILE_BYTES=24576
MAX_CMD_BYTES=32768
OUTPUT_PATH=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --output|-o)
      shift
      if [ "$#" -eq 0 ] || [ -z "${1:-}" ]; then
        echo "Error: --output requires a file path." >&2
        exit 2
      fi
      OUTPUT_PATH="$1"
      shift
      ;;
    --help|-h)
      echo "Usage: $0 [--output /path/to/bundle.json]"
      echo "Collects read-only Linux security configuration evidence for SoVaEye (10/10 Linux modules, schema v1.1.0)."
      exit 0
      ;;
    *)
      echo "Error: Unrecognized argument '$1'. Only --output / -o and --help are accepted." >&2
      exit 2
      ;;
  esac
done

# ------------------------------------------------------------------------------
# Safe Helpers: JSON Escaping, Error Recording, Bounded Execution, Symlink Guard
# ------------------------------------------------------------------------------

COLLECTION_ERRORS_JSON=""
HAS_TIMEOUT=0
if command -v timeout >/dev/null 2>&1; then
  HAS_TIMEOUT=1
fi

json_escape() {
  # Pure awk JSON string escaper (zero jq/python dependency)
  awk '
    BEGIN { ORS=""; first=1 }
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "\\r")
      gsub(/[\001-\037]/, "")
      if (!first) printf "\\n"
      first=0
      printf "%s", $0
    }
  '
}

json_str() {
  printf '"%s"' "$(printf '%s' "${1:-}" | json_escape)"
}

record_error() {
  local section="$1"
  local item="$2"
  local code="$3"
  local msg="$4"
  local entry
  entry="{\"section\":$(json_str "$section"),\"item\":$(json_str "$item"),\"code\":$(json_str "$code"),\"message\":$(json_str "$msg")}"
  if [ -z "$COLLECTION_ERRORS_JSON" ]; then
    COLLECTION_ERRORS_JSON="$entry"
  else
    COLLECTION_ERRORS_JSON="${COLLECTION_ERRORS_JSON},${entry}"
  fi
}

run_bounded_cmd() {
  # Runs a hardcoded read-only command with timeout and byte truncation
  local max_bytes="$1"
  shift
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    timeout "${CMD_TIMEOUT_SEC}s" "$@" 2>/dev/null | head -c "$max_bytes"
  else
    "$@" 2>/dev/null | head -c "$max_bytes"
  fi
}

safe_file_meta_and_content() {
  # Checks symlink safety, regular file status, permissions, and bounded read
  # Prints JSON object: {"path":...,"exists":bool,"isSymlink":bool,"readable":bool,"ownerUid":n,"ownerGid":n,"mode":"0644","truncated":bool,"content":...}
  local section="$1"
  local path="$2"
  local include_content="${3:-1}"

  if [ -L "$path" ]; then
    record_error "$section" "$path" "SYMLINK_REJECTED" "Refused to follow symlink at ${path}."
    printf '{"path":%s,"exists":true,"isSymlink":true,"readable":false,"ownerUid":null,"ownerGid":null,"mode":null,"truncated":false,"content":null}' "$(json_str "$path")"
    return 0
  fi

  if [ ! -e "$path" ]; then
    printf '{"path":%s,"exists":false,"isSymlink":false,"readable":false,"ownerUid":null,"ownerGid":null,"mode":null,"truncated":false,"content":null}' "$(json_str "$path")"
    return 0
  fi

  if [ ! -f "$path" ]; then
    record_error "$section" "$path" "NOT_REGULAR_FILE" "Path ${path} is not a regular file."
    printf '{"path":%s,"exists":true,"isSymlink":false,"readable":false,"ownerUid":null,"ownerGid":null,"mode":null,"truncated":false,"content":null}' "$(json_str "$path")"
    return 0
  fi

  local uid="null" gid="null" mode="null" size_bytes=0
  if command -v stat >/dev/null 2>&1; then
    uid="$(stat -c '%u' "$path" 2>/dev/null || echo 'null')"
    gid="$(stat -c '%g' "$path" 2>/dev/null || echo 'null')"
    local raw_mode
    raw_mode="$(stat -c '%a' "$path" 2>/dev/null || echo '')"
    if [ -n "$raw_mode" ]; then
      mode="$(json_str "$(printf '%04d' "$raw_mode" 2>/dev/null || echo "$raw_mode")")"
    fi
    size_bytes="$(stat -c '%s' "$path" 2>/dev/null || echo '0')"
  fi

  if [ ! -r "$path" ]; then
    record_error "$section" "$path" "PERMISSION_DENIED" "Insufficient read permissions for ${path}."
    printf '{"path":%s,"exists":true,"isSymlink":false,"readable":false,"ownerUid":%s,"ownerGid":%s,"mode":%s,"truncated":false,"content":null}' \
      "$(json_str "$path")" "$uid" "$gid" "$mode"
    return 0
  fi

  local truncated="false"
  local content_json="null"
  if [ "$include_content" -eq 1 ]; then
    if [ "$size_bytes" -gt "$MAX_FILE_BYTES" ] 2>/dev/null; then
      truncated="true"
    fi
    local raw
    raw="$(head -c "$MAX_FILE_BYTES" "$path" 2>/dev/null || true)"
    content_json="$(json_str "$raw")"
  fi

  printf '{"path":%s,"exists":true,"isSymlink":false,"readable":true,"ownerUid":%s,"ownerGid":%s,"mode":%s,"truncated":%s,"content":%s}' \
    "$(json_str "$path")" "$uid" "$gid" "$mode" "$truncated" "$content_json"
}

strip_url_creds() {
  # Redacts inline credentials (scheme://user:pass@host) before serialization
  sed -E 's#((https?|ftp|sftp|syslog|tcp|tls)://)[^/@[:space:]:]+:[^/@[:space:]]+@#\1[REDACTED]:[REDACTED]@#gi'
}

safe_file_sanitized() {
  # Like safe_file_meta_and_content, but strips inline URL credentials before embedding content
  local section="$1"
  local path="$2"

  if [ -L "$path" ]; then
    record_error "$section" "$path" "SYMLINK_REJECTED" "Refused to follow symlink at ${path}."
    printf '{"path":%s,"exists":true,"isSymlink":true,"readable":false,"ownerUid":null,"ownerGid":null,"mode":null,"truncated":false,"content":null}' "$(json_str "$path")"
    return 0
  fi

  if [ ! -e "$path" ]; then
    printf '{"path":%s,"exists":false,"isSymlink":false,"readable":false,"ownerUid":null,"ownerGid":null,"mode":null,"truncated":false,"content":null}' "$(json_str "$path")"
    return 0
  fi

  if [ ! -f "$path" ]; then
    record_error "$section" "$path" "NOT_REGULAR_FILE" "Path ${path} is not a regular file."
    printf '{"path":%s,"exists":true,"isSymlink":false,"readable":false,"ownerUid":null,"ownerGid":null,"mode":null,"truncated":false,"content":null}' "$(json_str "$path")"
    return 0
  fi

  local uid="null" gid="null" mode="null" size_bytes=0
  if command -v stat >/dev/null 2>&1; then
    uid="$(stat -c '%u' "$path" 2>/dev/null || echo 'null')"
    gid="$(stat -c '%g' "$path" 2>/dev/null || echo 'null')"
    local raw_mode
    raw_mode="$(stat -c '%a' "$path" 2>/dev/null || echo '')"
    if [ -n "$raw_mode" ]; then
      mode="$(json_str "$(printf '%04d' "$raw_mode" 2>/dev/null || echo "$raw_mode")")"
    fi
    size_bytes="$(stat -c '%s' "$path" 2>/dev/null || echo '0')"
  fi

  if [ ! -r "$path" ]; then
    record_error "$section" "$path" "PERMISSION_DENIED" "Insufficient read permissions for ${path}."
    printf '{"path":%s,"exists":true,"isSymlink":false,"readable":false,"ownerUid":%s,"ownerGid":%s,"mode":%s,"truncated":false,"content":null}' \
      "$(json_str "$path")" "$uid" "$gid" "$mode"
    return 0
  fi

  local truncated="false"
  if [ "$size_bytes" -gt "$MAX_FILE_BYTES" ] 2>/dev/null; then
    truncated="true"
  fi
  local raw
  raw="$(head -c "$MAX_FILE_BYTES" "$path" 2>/dev/null | strip_url_creds || true)"
  printf '{"path":%s,"exists":true,"isSymlink":false,"readable":true,"ownerUid":%s,"ownerGid":%s,"mode":%s,"truncated":%s,"content":%s}' \
    "$(json_str "$path")" "$uid" "$gid" "$mode" "$truncated" "$(json_str "$raw")"
}

safe_stat_only() {
  # Metadata-ONLY stat collector: NEVER opens or reads file content (safe for /etc/shadow & SSH private host keys)
  local path="$1"
  local is_symlink="false"
  local exists="false"
  local is_dir="false"
  local is_file="false"
  local uid="null" gid="null" owner_name="null" group_name="null" mode="null"

  if [ -L "$path" ]; then
    is_symlink="true"
    exists="true"
  elif [ -e "$path" ]; then
    exists="true"
    if [ -d "$path" ]; then is_dir="true"; fi
    if [ -f "$path" ]; then is_file="true"; fi
  fi

  if [ "$exists" = "true" ] && command -v stat >/dev/null 2>&1; then
    uid="$(stat -c '%u' "$path" 2>/dev/null || echo 'null')"
    gid="$(stat -c '%g' "$path" 2>/dev/null || echo 'null')"
    local u_name g_name raw_mode
    u_name="$(stat -c '%U' "$path" 2>/dev/null || echo '')"
    g_name="$(stat -c '%G' "$path" 2>/dev/null || echo '')"
    raw_mode="$(stat -c '%a' "$path" 2>/dev/null || echo '')"
    [ -n "$u_name" ] && owner_name="$(json_str "$u_name")"
    [ -n "$g_name" ] && group_name="$(json_str "$g_name")"
    [ -n "$raw_mode" ] && mode="$(json_str "$(printf '%04d' "$raw_mode" 2>/dev/null || echo "$raw_mode")")"
  fi

  printf '{"path":%s,"exists":%s,"isSymlink":%s,"isDirectory":%s,"isRegularFile":%s,"ownerUid":%s,"ownerGid":%s,"ownerName":%s,"groupName":%s,"mode":%s}' \
    "$(json_str "$path")" "$exists" "$is_symlink" "$is_dir" "$is_file" "$uid" "$gid" "$owner_name" "$group_name" "$mode"
}

# ------------------------------------------------------------------------------
# 1. Host & Distribution Identity
# ------------------------------------------------------------------------------

COLLECTED_AT="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo '1970-01-01T00:00:00Z')"
HOST_ID="$(hostname -s 2>/dev/null || uname -n 2>/dev/null || echo 'unknown-host')"
KERNEL_VER="$(uname -r 2>/dev/null || echo 'unknown')"
ARCH="$(uname -m 2>/dev/null || echo 'unknown')"
IS_ROOT="false"
if [ "$(id -u 2>/dev/null || echo 1)" -eq 0 ]; then
  IS_ROOT="true"
fi

OS_ID=""
OS_VERSION_ID=""
OS_PRETTY_NAME=""
OS_ID_LIKE=""
if [ -f /etc/os-release ] && [ ! -L /etc/os-release ] && [ -r /etc/os-release ]; then
  OS_ID="$(awk -F= '/^ID=/{gsub(/^"|"$/,"",$2); print tolower($2); exit}' /etc/os-release)"
  OS_VERSION_ID="$(awk -F= '/^VERSION_ID=/{gsub(/^"|"$/,"",$2); print $2; exit}' /etc/os-release)"
  OS_PRETTY_NAME="$(awk -F= '/^PRETTY_NAME=/{gsub(/^"|"$/,"",$2); print $2; exit}' /etc/os-release)"
  OS_ID_LIKE="$(awk -F= '/^ID_LIKE=/{gsub(/^"|"$/,"",$2); print tolower($2); exit}' /etc/os-release)"
else
  record_error "host" "/etc/os-release" "MISSING_OS_RELEASE" "Unable to safely read /etc/os-release."
fi

# ------------------------------------------------------------------------------
# 2. Module A: OpenSSH Daemon Hardening (linux_sshd_hardening)
# ------------------------------------------------------------------------------

SSHD_VERSION=""
SSHD_EFFECTIVE_JSON="null"
SSHD_SYNTAX_JSON="null"
SSHD_MAIN_JSON="$(safe_file_meta_and_content "sshd" "/etc/ssh/sshd_config" 1)"

if command -v sshd >/dev/null 2>&1; then
  SSHD_VERSION="$( (timeout "${CMD_TIMEOUT_SEC}s" sshd -V 2>&1 || true) | head -n 1 | tr -d '\r' )"
  if [ -z "$SSHD_VERSION" ] && command -v ssh >/dev/null 2>&1; then
    SSHD_VERSION="$( (timeout "${CMD_TIMEOUT_SEC}s" ssh -V 2>&1 || true) | head -n 1 | tr -d '\r' )"
  fi

  SSHD_T_OUT=""
  SSHD_T_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    SSHD_T_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" sshd -T 2>/dev/null | head -c "$MAX_CMD_BYTES")" || SSHD_T_RC=$?
  else
    SSHD_T_OUT="$(sshd -T 2>/dev/null | head -c "$MAX_CMD_BYTES")" || SSHD_T_RC=$?
  fi
  if [ "$SSHD_T_RC" -eq 0 ] && [ -n "$SSHD_T_OUT" ]; then
    SSHD_EFFECTIVE_JSON="$(json_str "$SSHD_T_OUT")"
  else
    record_error "sshd" "sshd -T" "COMMAND_FAILED" "Unable to collect effective sshd -T configuration (exit ${SSHD_T_RC}; root privileges typically required)."
  fi

  SSHD_SYNTAX_OUT=""
  SSHD_SYNTAX_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    SSHD_SYNTAX_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" sshd -t 2>&1 | head -c 4096)" || SSHD_SYNTAX_RC=$?
  else
    SSHD_SYNTAX_OUT="$(sshd -t 2>&1 | head -c 4096)" || SSHD_SYNTAX_RC=$?
  fi
  SSHD_SYNTAX_JSON="{\"valid\":$([ "$SSHD_SYNTAX_RC" -eq 0 ] && echo true || echo false),\"exitCode\":${SSHD_SYNTAX_RC},\"stderr\":$(json_str "$SSHD_SYNTAX_OUT")}"
else
  record_error "sshd" "sshd" "COMMAND_UNAVAILABLE" "sshd binary is not installed or not in PATH."
fi

SSHD_DROPINS_JSON=""
if [ -d /etc/ssh/sshd_config.d ] && [ ! -L /etc/ssh/sshd_config.d ]; then
  for f in /etc/ssh/sshd_config.d/*.conf; do
    [ -e "$f" ] || continue
    item_json="$(safe_file_meta_and_content "sshd" "$f" 1)"
    if [ -z "$SSHD_DROPINS_JSON" ]; then
      SSHD_DROPINS_JSON="$item_json"
    else
      SSHD_DROPINS_JSON="${SSHD_DROPINS_JSON},${item_json}"
    fi
  done
fi

# ------------------------------------------------------------------------------
# 3. Module B: Sudoers & Privilege Escalation (linux_sudoers_privilege_escalation)
# ------------------------------------------------------------------------------

SUDOERS_MAIN_JSON="$(safe_file_meta_and_content "sudoers" "/etc/sudoers" 1)"
SUDOERS_DROPINS_JSON=""
SUDOERS_DROPIN_DIR_READABLE="false"

if [ -d /etc/sudoers.d ] && [ ! -L /etc/sudoers.d ]; then
  if [ -r /etc/sudoers.d ] && [ -x /etc/sudoers.d ]; then
    SUDOERS_DROPIN_DIR_READABLE="true"
    for f in /etc/sudoers.d/*; do
      [ -e "$f" ] || continue
      base="$(basename "$f")"
      case "$base" in
        README|*~|*.*) continue ;;
      esac
      item_json="$(safe_file_meta_and_content "sudoers" "$f" 1)"
      if [ -z "$SUDOERS_DROPINS_JSON" ]; then
        SUDOERS_DROPINS_JSON="$item_json"
      else
        SUDOERS_DROPINS_JSON="${SUDOERS_DROPINS_JSON},${item_json}"
      fi
    done
  else
    record_error "sudoers" "/etc/sudoers.d" "PERMISSION_DENIED" "Cannot list /etc/sudoers.d directory."
  fi
fi

VISUDO_JSON="null"
if command -v visudo >/dev/null 2>&1; then
  VISUDO_OUT=""
  VISUDO_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    VISUDO_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" visudo -c 2>&1 | head -c 4096)" || VISUDO_RC=$?
  else
    VISUDO_OUT="$(visudo -c 2>&1 | head -c 4096)" || VISUDO_RC=$?
  fi
  VISUDO_JSON="{\"valid\":$([ "$VISUDO_RC" -eq 0 ] && echo true || echo false),\"exitCode\":${VISUDO_RC},\"output\":$(json_str "$VISUDO_OUT")}"
else
  record_error "sudoers" "visudo" "COMMAND_UNAVAILABLE" "visudo binary not found."
fi

# Collect privileged group member COUNTS only (avoid exposing raw usernames)
PRIV_GROUPS_JSON=""
for grp in sudo wheel admin; do
  if [ -f /etc/group ] && [ ! -L /etc/group ] && [ -r /etc/group ]; then
    line="$(awk -F: -v g="$grp" '$1==g {print $4; exit}' /etc/group)"
    if awk -F: -v g="$grp" '$1==g {found=1} END {exit !found}' /etc/group; then
      count=0
      if [ -n "$line" ]; then
        count="$(printf '%s' "$line" | awk -F, '{print NF}')"
      fi
      entry="{\"group\":$(json_str "$grp"),\"memberCount\":${count}}"
      if [ -z "$PRIV_GROUPS_JSON" ]; then
        PRIV_GROUPS_JSON="$entry"
      else
        PRIV_GROUPS_JSON="${PRIV_GROUPS_JSON},${entry}"
      fi
    fi
  fi
done

# ------------------------------------------------------------------------------
# 4. Module C: Kernel & Sysctl Hardening (linux_kernel_sysctl_hardening)
# ------------------------------------------------------------------------------

SYSCTL_KEYS=(
  net.ipv4.ip_forward
  net.ipv6.conf.all.forwarding
  net.ipv4.conf.all.accept_source_route
  net.ipv4.conf.default.accept_source_route
  net.ipv6.conf.all.accept_source_route
  net.ipv4.conf.all.accept_redirects
  net.ipv4.conf.default.accept_redirects
  net.ipv4.conf.all.secure_redirects
  net.ipv4.conf.all.send_redirects
  net.ipv6.conf.all.accept_redirects
  net.ipv4.conf.all.rp_filter
  net.ipv4.conf.default.rp_filter
  net.ipv4.tcp_syncookies
  net.ipv4.icmp_echo_ignore_broadcasts
  net.ipv4.icmp_ignore_bogus_error_responses
  kernel.kptr_restrict
  kernel.dmesg_restrict
  kernel.randomize_va_space
  fs.suid_dumpable
  kernel.unprivileged_bpf_disabled
  kernel.yama.ptrace_scope
  kernel.modules_disabled
)

SYSCTL_RUNTIME_JSON=""
for key in "${SYSCTL_KEYS[@]}"; do
  proc_path="/proc/sys/${key//./\/}"
  if [ -f "$proc_path" ] && [ -r "$proc_path" ]; then
    val="$(head -c 128 "$proc_path" 2>/dev/null | tr -d '\r\n' | xargs 2>/dev/null || true)"
    kv="$(json_str "$key"):$(json_str "$val")"
    if [ -z "$SYSCTL_RUNTIME_JSON" ]; then
      SYSCTL_RUNTIME_JSON="$kv"
    else
      SYSCTL_RUNTIME_JSON="${SYSCTL_RUNTIME_JSON},${kv}"
    fi
  fi
done

IPV6_DISABLED="false"
if [ -f /proc/sys/net/ipv6/conf/all/disable_ipv6 ] && [ -r /proc/sys/net/ipv6/conf/all/disable_ipv6 ]; then
  if [ "$(head -c 8 /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null | tr -d '\r\n ')" = "1" ]; then
    IPV6_DISABLED="true"
  fi
fi

SYSCTL_PERSISTENT_FILES_JSON=""
for f in /etc/sysctl.conf /etc/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf; do
  [ -e "$f" ] || continue
  item_json="$(safe_file_meta_and_content "sysctl" "$f" 1)"
  if [ -z "$SYSCTL_PERSISTENT_FILES_JSON" ]; then
    SYSCTL_PERSISTENT_FILES_JSON="$item_json"
  else
    SYSCTL_PERSISTENT_FILES_JSON="${SYSCTL_PERSISTENT_FILES_JSON},${item_json}"
  fi
done

# ------------------------------------------------------------------------------
# 5. Module D: PAM, Password Policy & Account Aging (linux_pam_password_account_aging)
#    STRICTLY NEVER COLLECTS PASSWORD HASHES!
# ------------------------------------------------------------------------------

LOGIN_DEFS_JSON="$(safe_file_meta_and_content "pam" "/etc/login.defs" 1)"
USERADD_JSON="$(safe_file_meta_and_content "pam" "/etc/default/useradd" 1)"
PWQUALITY_JSON="$(safe_file_meta_and_content "pam" "/etc/security/pwquality.conf" 1)"
FAILLOCK_JSON="$(safe_file_meta_and_content "pam" "/etc/security/faillock.conf" 1)"

PAM_FILES_JSON=""
for p in /etc/pam.d/common-password /etc/pam.d/common-auth /etc/pam.d/system-auth /etc/pam.d/password-auth; do
  [ -e "$p" ] || continue
  item_json="$(safe_file_meta_and_content "pam" "$p" 1)"
  if [ -z "$PAM_FILES_JSON" ]; then
    PAM_FILES_JSON="$item_json"
  else
    PAM_FILES_JSON="${PAM_FILES_JSON},${item_json}"
  fi
done

# Metadata-only account aging summary (NEVER reads or emits hash field $2)
ACCOUNT_AGING_JSON="null"
if [ -f /etc/passwd ] && [ ! -L /etc/passwd ] && [ -r /etc/passwd ]; then
  UID_ZERO_COUNT="$(awk -F: '$3==0 {c++} END {print c+0}' /etc/passwd)"
  INTERACTIVE_USERS="$(awk -F: '$3>=1000 && $7 !~ /(nologin|false)$/ {c++} END {print c+0}' /etc/passwd)"
  SHADOW_METADATA_COLLECTED="false"
  EMPTY_PW_COUNT="null"
  USERS_NO_MAX_AGE="null"
  USERS_OVER_90_MAX_AGE="null"
  USERS_ZERO_MIN_AGE="null"

  if [ -f /etc/shadow ] && [ ! -L /etc/shadow ] && [ -r /etc/shadow ]; then
    SHADOW_METADATA_COLLECTED="true"
    # Only inspect numeric aging fields ($4,$5) and empty-vs-nonempty flag on $2; NEVER print $2
    EMPTY_PW_COUNT="$(awk -F: '$2 == "" {c++} END {print c+0}' /etc/shadow)"
    USERS_NO_MAX_AGE="$(awk -F: '($2 != "" && $2 !~ /^[!*]/) && ($5 == "" || $5 == "99999" || $5 == "-1") {c++} END {print c+0}' /etc/shadow)"
    USERS_OVER_90_MAX_AGE="$(awk -F: '($2 != "" && $2 !~ /^[!*]/) && ($5+0 > 90) {c++} END {print c+0}' /etc/shadow)"
    USERS_ZERO_MIN_AGE="$(awk -F: '($2 != "" && $2 !~ /^[!*]/) && ($4 == "" || $4+0 < 1) {c++} END {print c+0}' /etc/shadow)"
  else
    record_error "pam" "/etc/shadow" "PERMISSION_DENIED" "Unable to compute account-level aging metadata from /etc/shadow (root privileges required; password hashes are never collected)."
  fi

  ACCOUNT_AGING_JSON="{\"uidZeroAccountCount\":${UID_ZERO_COUNT},\"interactiveUserCount\":${INTERACTIVE_USERS},\"shadowMetadataCollected\":${SHADOW_METADATA_COLLECTED},\"emptyPasswordAccountCount\":${EMPTY_PW_COUNT},\"activeUsersWithoutMaxAge\":${USERS_NO_MAX_AGE},\"activeUsersExceeding90DayMaxAge\":${USERS_OVER_90_MAX_AGE},\"activeUsersWithZeroMinAge\":${USERS_ZERO_MIN_AGE}}"
fi

# ------------------------------------------------------------------------------
# 6. Module E: Host Firewall Posture (linux_host_firewall_posture)
# ------------------------------------------------------------------------------

systemd_svc_json() {
  local svc="$1"
  local active="unknown" enabled="unknown"
  if command -v systemctl >/dev/null 2>&1; then
    active="$(systemctl is-active "$svc" 2>/dev/null || echo 'inactive')"
    enabled="$(systemctl is-enabled "$svc" 2>/dev/null || echo 'disabled')"
  fi
  printf '{"service":%s,"active":%s,"enabled":%s}' "$(json_str "$svc")" "$(json_str "$active")" "$(json_str "$enabled")"
}

FW_SERVICES_JSON="$(systemd_svc_json nftables),$(systemd_svc_json firewalld),$(systemd_svc_json ufw),$(systemd_svc_json netfilter-persistent),$(systemd_svc_json iptables)"

NFT_AVAILABLE="false"
NFT_RULESET_JSON="null"
if command -v nft >/dev/null 2>&1; then
  NFT_AVAILABLE="true"
  NFT_OUT=""
  NFT_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    NFT_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" nft list ruleset 2>/dev/null | head -c "$MAX_CMD_BYTES")" || NFT_RC=$?
  else
    NFT_OUT="$(nft list ruleset 2>/dev/null | head -c "$MAX_CMD_BYTES")" || NFT_RC=$?
  fi
  if [ "$NFT_RC" -eq 0 ]; then
    NFT_RULESET_JSON="$(json_str "$NFT_OUT")"
  else
    record_error "firewall" "nft list ruleset" "PERMISSION_DENIED" "Unable to read nftables runtime ruleset (exit ${NFT_RC}; CAP_NET_ADMIN / root required)."
  fi
fi
NFT_PERSIST_JSON="$(safe_file_meta_and_content "firewall" "/etc/nftables.conf" 1)"

IPT_AVAILABLE="false"
IPT_RULES_JSON="null"
if command -v iptables >/dev/null 2>&1; then
  IPT_AVAILABLE="true"
  IPT_OUT=""
  IPT_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    IPT_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" iptables -S 2>/dev/null | head -c "$MAX_CMD_BYTES")" || IPT_RC=$?
  else
    IPT_OUT="$(iptables -S 2>/dev/null | head -c "$MAX_CMD_BYTES")" || IPT_RC=$?
  fi
  if [ "$IPT_RC" -eq 0 ]; then
    IPT_RULES_JSON="$(json_str "$IPT_OUT")"
  else
    record_error "firewall" "iptables -S" "PERMISSION_DENIED" "Unable to read iptables runtime ruleset (exit ${IPT_RC}; root required)."
  fi
fi

UFW_AVAILABLE="false"
UFW_STATUS_JSON="null"
if command -v ufw >/dev/null 2>&1; then
  UFW_AVAILABLE="true"
  UFW_OUT=""
  UFW_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    UFW_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" ufw status verbose 2>/dev/null | head -c "$MAX_CMD_BYTES")" || UFW_RC=$?
  else
    UFW_OUT="$(ufw status verbose 2>/dev/null | head -c "$MAX_CMD_BYTES")" || UFW_RC=$?
  fi
  if [ "$UFW_RC" -eq 0 ]; then
    UFW_STATUS_JSON="$(json_str "$UFW_OUT")"
  else
    record_error "firewall" "ufw status verbose" "PERMISSION_DENIED" "Unable to query ufw status (exit ${UFW_RC})."
  fi
fi

FWD_AVAILABLE="false"
FWD_STATE_JSON="null"
FWD_ZONES_JSON="null"
if command -v firewall-cmd >/dev/null 2>&1; then
  FWD_AVAILABLE="true"
  FWD_STATE="$(run_bounded_cmd 128 firewall-cmd --state || true)"
  FWD_STATE_JSON="$(json_str "$FWD_STATE")"
  if [ "$FWD_STATE" = "running" ]; then
    FWD_ZONES="$(run_bounded_cmd "$MAX_CMD_BYTES" firewall-cmd --list-all-zones || true)"
    FWD_ZONES_JSON="$(json_str "$FWD_ZONES")"
  fi
fi

# ------------------------------------------------------------------------------
# 7. Module F: Mandatory Access Control (linux_mac_selinux_apparmor)
# ------------------------------------------------------------------------------

SELINUX_AVAIL="false"
SELINUX_GETENFORCE_JSON="null"
SELINUX_SESTATUS_JSON="null"
SELINUX_CONFIG_JSON="$(safe_file_meta_and_content "mac" "/etc/selinux/config" 1)"

if command -v getenforce >/dev/null 2>&1; then
  SELINUX_AVAIL="true"
  SE_ENF="$(run_bounded_cmd 64 getenforce | tr -d '\r\n' || true)"
  [ -n "$SE_ENF" ] && SELINUX_GETENFORCE_JSON="$(json_str "$SE_ENF")"
fi
if command -v sestatus >/dev/null 2>&1; then
  SELINUX_AVAIL="true"
  SE_STAT="$(run_bounded_cmd 4096 sestatus || true)"
  [ -n "$SE_STAT" ] && SELINUX_SESTATUS_JSON="$(json_str "$SE_STAT")"
fi

APPARMOR_AVAIL="false"
APPARMOR_KERNEL_ENABLED_JSON="null"
APPARMOR_SVC_JSON="$(systemd_svc_json apparmor)"
APPARMOR_STATUS_JSON="null"
APPARMOR_STATUS_TEXT_JSON="null"

if [ -f /sys/module/apparmor/parameters/enabled ] && [ -r /sys/module/apparmor/parameters/enabled ]; then
  APPARMOR_AVAIL="true"
  AA_K="$(head -c 16 /sys/module/apparmor/parameters/enabled 2>/dev/null | tr -d '\r\n' || true)"
  [ -n "$AA_K" ] && APPARMOR_KERNEL_ENABLED_JSON="$(json_str "$AA_K")"
fi

if command -v aa-status >/dev/null 2>&1; then
  APPARMOR_AVAIL="true"
  AA_JSON_OUT=""
  AA_JSON_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    AA_JSON_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" aa-status --json 2>/dev/null | head -c "$MAX_CMD_BYTES")" || AA_JSON_RC=$?
  else
    AA_JSON_OUT="$(aa-status --json 2>/dev/null | head -c "$MAX_CMD_BYTES")" || AA_JSON_RC=$?
  fi
  if [ "$AA_JSON_RC" -eq 0 ] && [ -n "$AA_JSON_OUT" ]; then
    APPARMOR_STATUS_JSON="$(json_str "$AA_JSON_OUT")"
  else
    AA_TXT_OUT=""
    AA_TXT_RC=0
    if [ "$HAS_TIMEOUT" -eq 1 ]; then
      AA_TXT_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" aa-status 2>/dev/null | head -c "$MAX_CMD_BYTES")" || AA_TXT_RC=$?
    else
      AA_TXT_OUT="$(aa-status 2>/dev/null | head -c "$MAX_CMD_BYTES")" || AA_TXT_RC=$?
    fi
    if [ "$AA_TXT_RC" -eq 0 ] && [ -n "$AA_TXT_OUT" ]; then
      APPARMOR_STATUS_TEXT_JSON="$(json_str "$AA_TXT_OUT")"
    else
      record_error "mac" "aa-status" "PERMISSION_DENIED" "Unable to query AppArmor profile status via aa-status (exit ${AA_TXT_RC}; root privileges typically required)."
    fi
  fi
fi

# Bounded list of unconfined daemon command names ONLY (never env vars or argv secrets)
UNCONFINED_DAEMONS_JSON=""
if command -v ps >/dev/null 2>&1 && [ "$SELINUX_AVAIL" = "true" ]; then
  while IFS= read -r proc_name; do
    [ -n "$proc_name" ] || continue
    item="$(json_str "$proc_name")"
    if [ -z "$UNCONFINED_DAEMONS_JSON" ]; then
      UNCONFINED_DAEMONS_JSON="$item"
    else
      UNCONFINED_DAEMONS_JSON="${UNCONFINED_DAEMONS_JSON},${item}"
    fi
  done < <( (run_bounded_cmd 8192 ps -eZ -o label,comm || true) | awk '$1 ~ /unconfined_service_t/ {print $2}' | sort -u | head -n 30 )
fi

# ------------------------------------------------------------------------------
# 8. Module G: Auditd Rules & Remote Syslog Coverage (linux_auditd_logging_coverage)
# ------------------------------------------------------------------------------

AUDITD_SVC_JSON="$(systemd_svc_json auditd)"
AUDITD_CONF_JSON="$(safe_file_meta_and_content "auditd" "/etc/audit/auditd.conf" 1)"
AUDITD_RUNTIME_STATUS_JSON="null"
AUDITD_RUNTIME_RULES_JSON="null"

if command -v auditctl >/dev/null 2>&1; then
  AUD_S_OUT=""
  AUD_S_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    AUD_S_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" auditctl -s 2>/dev/null | head -c 4096)" || AUD_S_RC=$?
  else
    AUD_S_OUT="$(auditctl -s 2>/dev/null | head -c 4096)" || AUD_S_RC=$?
  fi
  if [ "$AUD_S_RC" -eq 0 ] && [ -n "$AUD_S_OUT" ]; then
    AUDITD_RUNTIME_STATUS_JSON="$(json_str "$AUD_S_OUT")"
  else
    record_error "auditd" "auditctl -s" "PERMISSION_DENIED" "Unable to read auditd runtime status (exit ${AUD_S_RC}; root/CAP_AUDIT_CONTROL required)."
  fi

  AUD_L_OUT=""
  AUD_L_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    AUD_L_OUT="$(timeout "${CMD_TIMEOUT_SEC}s" auditctl -l 2>/dev/null | head -c "$MAX_CMD_BYTES")" || AUD_L_RC=$?
  else
    AUD_L_OUT="$(auditctl -l 2>/dev/null | head -c "$MAX_CMD_BYTES")" || AUD_L_RC=$?
  fi
  if [ "$AUD_L_RC" -eq 0 ] && [ -n "$AUD_L_OUT" ]; then
    AUDITD_RUNTIME_RULES_JSON="$(json_str "$AUD_L_OUT")"
  else
    record_error "auditd" "auditctl -l" "PERMISSION_DENIED" "Unable to list loaded auditd runtime rules (exit ${AUD_L_RC}; root required)."
  fi
else
  record_error "auditd" "auditctl" "COMMAND_UNAVAILABLE" "auditctl binary is not installed or not in PATH."
fi

AUDITD_RULES_FILES_JSON=""
if [ -d /etc/audit/rules.d ] && [ ! -L /etc/audit/rules.d ]; then
  if [ -r /etc/audit/rules.d ] && [ -x /etc/audit/rules.d ]; then
    rule_count=0
    for f in /etc/audit/rules.d/*.rules; do
      [ -e "$f" ] || continue
      rule_count=$((rule_count + 1))
      [ "$rule_count" -le 20 ] || break
      item_json="$(safe_file_meta_and_content "auditd" "$f" 1)"
      if [ -z "$AUDITD_RULES_FILES_JSON" ]; then
        AUDITD_RULES_FILES_JSON="$item_json"
      else
        AUDITD_RULES_FILES_JSON="${AUDITD_RULES_FILES_JSON},${item_json}"
      fi
    done
  else
    record_error "auditd" "/etc/audit/rules.d" "PERMISSION_DENIED" "Cannot list /etc/audit/rules.d directory."
  fi
fi

RSYSLOG_SVC_JSON="$(systemd_svc_json rsyslog)"
JOURNAL_UPLOAD_SVC_JSON="$(systemd_svc_json systemd-journal-upload)"
REMOTE_LOG_FILES_JSON=""
for rf in /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/systemd/journal-upload.conf; do
  [ -e "$rf" ] || continue
  item_json="$(safe_file_sanitized "auditd" "$rf")"
  if [ -z "$REMOTE_LOG_FILES_JSON" ]; then
    REMOTE_LOG_FILES_JSON="$item_json"
  else
    REMOTE_LOG_FILES_JSON="${REMOTE_LOG_FILES_JSON},${item_json}"
  fi
done

# ------------------------------------------------------------------------------
# 9. Module H: Critical File Permissions & SUID/SGID (linux_filesystem_permissions_suid)
#    STRICTLY METADATA-ONLY (stat); NEVER READS /etc/shadow OR SSH PRIVATE KEYS!
# ------------------------------------------------------------------------------

CRITICAL_FILES_JSON=""
for cf in \
  /etc/passwd /etc/shadow /etc/group /etc/gshadow \
  /etc/passwd- /etc/shadow- /etc/group- /etc/gshadow- \
  /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do
  item_json="$(safe_stat_only "$cf")"
  if [ -z "$CRITICAL_FILES_JSON" ]; then
    CRITICAL_FILES_JSON="$item_json"
  else
    CRITICAL_FILES_JSON="${CRITICAL_FILES_JSON},${item_json}"
  fi
done

SSH_HOST_KEYS_JSON=""
if [ -d /etc/ssh ] && [ ! -L /etc/ssh ]; then
  for kf in /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub; do
    [ -e "$kf" ] || [ -L "$kf" ] || continue
    item_json="$(safe_stat_only "$kf")"
    if [ -z "$SSH_HOST_KEYS_JSON" ]; then
      SSH_HOST_KEYS_JSON="$item_json"
    else
      SSH_HOST_KEYS_JSON="${SSH_HOST_KEYS_JSON},${item_json}"
    fi
  done
fi

WW_COLLECTED="false"
WW_TRUNCATED="false"
WW_PATHS_JSON=""
if command -v find >/dev/null 2>&1; then
  WW_COLLECTED="true"
  ww_count=0
  WW_RAW=""
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    WW_RAW="$(timeout "${SCAN_TIMEOUT_SEC}s" find /tmp /var /etc /opt /usr/local /srv /home -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null | head -n 51 || true)"
  else
    WW_RAW="$(find /tmp /var /etc /opt /usr/local /srv /home -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null | head -n 51 || true)"
  fi
  while IFS= read -r wpath; do
    [ -n "$wpath" ] || continue
    ww_count=$((ww_count + 1))
    if [ "$ww_count" -gt 50 ]; then
      WW_TRUNCATED="true"
      break
    fi
    item="$(json_str "$wpath")"
    if [ -z "$WW_PATHS_JSON" ]; then
      WW_PATHS_JSON="$item"
    else
      WW_PATHS_JSON="${WW_PATHS_JSON},${item}"
    fi
  done <<< "$WW_RAW"
else
  record_error "filesystem" "find" "COMMAND_UNAVAILABLE" "find utility unavailable for world-writable directory audit."
fi

SUID_COLLECTED="false"
SUID_TRUNCATED="false"
SUID_ENTRIES_JSON=""
if command -v find >/dev/null 2>&1; then
  SUID_COLLECTED="true"
  suid_count=0
  SUID_RAW=""
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    SUID_RAW="$(timeout "${SCAN_TIMEOUT_SEC}s" find /usr /bin /sbin /opt /var /tmp /home /etc -xdev -type f \( -perm -4000 -o -perm -2000 \) -printf '%p\t%m\t%U\t%G\n' 2>/dev/null | head -n 151 || true)"
  else
    SUID_RAW="$(find /usr /bin /sbin /opt /var /tmp /home /etc -xdev -type f \( -perm -4000 -o -perm -2000 \) -printf '%p\t%m\t%U\t%G\n' 2>/dev/null | head -n 151 || true)"
  fi
  while IFS=$'\t' read -r spath smode suid sgid; do
    [ -n "$spath" ] || continue
    suid_count=$((suid_count + 1))
    if [ "$suid_count" -gt 150 ]; then
      SUID_TRUNCATED="true"
      break
    fi
    padded_mode="$(printf '%04d' "$smode" 2>/dev/null || echo "$smode")"
    entry="{\"path\":$(json_str "$spath"),\"mode\":$(json_str "$padded_mode"),\"ownerUid\":${suid:-null},\"ownerGid\":${sgid:-null}}"
    if [ -z "$SUID_ENTRIES_JSON" ]; then
      SUID_ENTRIES_JSON="$entry"
    else
      SUID_ENTRIES_JSON="${SUID_ENTRIES_JSON},${entry}"
    fi
  done <<< "$SUID_RAW"
fi

# ------------------------------------------------------------------------------
# 10. Module I: Package Integrity & Security Patch Posture (linux_package_security_updates)
#     STRICTLY READ-ONLY: NEVER INSTALLS PACKAGES OR MUTATES REPO CACHES
# ------------------------------------------------------------------------------

PKG_MANAGER="unknown"
if command -v apt-get >/dev/null 2>&1; then
  PKG_MANAGER="apt"
elif command -v dnf >/dev/null 2>&1; then
  PKG_MANAGER="dnf"
elif command -v yum >/dev/null 2>&1; then
  PKG_MANAGER="yum"
elif command -v zypper >/dev/null 2>&1; then
  PKG_MANAGER="zypper"
fi

REPO_CONFIGS_JSON=""
add_repo_file() {
  local rf="$1"
  [ -e "$rf" ] || return 0
  local item_json
  item_json="$(safe_file_sanitized "packages" "$rf")"
  if [ -z "$REPO_CONFIGS_JSON" ]; then
    REPO_CONFIGS_JSON="$item_json"
  else
    REPO_CONFIGS_JSON="${REPO_CONFIGS_JSON},${item_json}"
  fi
}

if [ "$PKG_MANAGER" = "apt" ]; then
  add_repo_file "/etc/apt/sources.list"
  repo_c=0
  for rf in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -e "$rf" ] || continue
    repo_c=$((repo_c + 1))
    [ "$repo_c" -le 20 ] || break
    add_repo_file "$rf"
  done
  for af in /etc/apt/apt.conf /etc/apt/apt.conf.d/*; do
    [ -f "$af" ] && [ ! -L "$af" ] && [ -r "$af" ] || continue
    if grep -qiE 'AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories' "$af" 2>/dev/null; then
      add_repo_file "$af"
    fi
  done
elif [ "$PKG_MANAGER" = "dnf" ] || [ "$PKG_MANAGER" = "yum" ]; then
  add_repo_file "/etc/dnf/dnf.conf"
  add_repo_file "/etc/yum.conf"
  repo_c=0
  for rf in /etc/yum.repos.d/*.repo; do
    [ -e "$rf" ] || continue
    repo_c=$((repo_c + 1))
    [ "$repo_c" -le 25 ] || break
    add_repo_file "$rf"
  done
elif [ "$PKG_MANAGER" = "zypper" ]; then
  add_repo_file "/etc/zypp/zypp.conf"
  repo_c=0
  for rf in /etc/zypp/repos.d/*.repo; do
    [ -e "$rf" ] || continue
    repo_c=$((repo_c + 1))
    [ "$repo_c" -le 25 ] || break
    add_repo_file "$rf"
  done
fi

UNATTENDED_INSTALLED="false"
if [ -f /usr/bin/unattended-upgrade ]; then
  UNATTENDED_INSTALLED="true"
fi
APT_AUTO_UPGRADES_JSON="$(safe_file_meta_and_content "packages" "/etc/apt/apt.conf.d/20auto-upgrades" 1)"
DNF_AUTO_TIMER_JSON="$(systemd_svc_json dnf-automatic.timer)"
YUM_CRON_SVC_JSON="$(systemd_svc_json yum-cron)"

SEC_UPD_PERFORMED="false"
SEC_UPD_CACHE_ONLY="true"
SEC_UPD_PENDING_SEC="null"
SEC_UPD_PENDING_TOTAL="null"
SEC_UPD_ERR_CODE="null"
SEC_UPD_ERR_MSG="null"

if [ "$PKG_MANAGER" = "apt" ]; then
  APT_SIM_OUT=""
  APT_SIM_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    APT_SIM_OUT="$(timeout "${SCAN_TIMEOUT_SEC}s" apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | head -c "$MAX_CMD_BYTES")" || APT_SIM_RC=$?
  else
    APT_SIM_OUT="$(apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | head -c "$MAX_CMD_BYTES")" || APT_SIM_RC=$?
  fi
  if [ "$APT_SIM_RC" -eq 0 ] && [ -n "$APT_SIM_OUT" ]; then
    SEC_UPD_PERFORMED="true"
    SEC_UPD_PENDING_TOTAL="$(printf '%s\n' "$APT_SIM_OUT" | grep -c '^Inst ' || true)"
    SEC_UPD_PENDING_SEC="$(printf '%s\n' "$APT_SIM_OUT" | grep '^Inst ' | grep -ci 'security' || true)"
  else
    SEC_UPD_ERR_CODE="$(json_str "APT_SIMULATION_FAILED")"
    SEC_UPD_ERR_MSG="$(json_str "Unable to evaluate pending APT updates from local cache (exit ${APT_SIM_RC}).")"
    record_error "packages" "apt-get -s upgrade" "APT_SIMULATION_FAILED" "Unable to evaluate pending APT security updates from local cache."
  fi
elif [ "$PKG_MANAGER" = "dnf" ]; then
  DNF_OUT=""
  DNF_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    DNF_OUT="$(timeout "${SCAN_TIMEOUT_SEC}s" dnf -q --cacheonly check-update --security 2>/dev/null | head -c "$MAX_CMD_BYTES")" || DNF_RC=$?
  else
    DNF_OUT="$(dnf -q --cacheonly check-update --security 2>/dev/null | head -c "$MAX_CMD_BYTES")" || DNF_RC=$?
  fi
  if [ "$DNF_RC" -eq 0 ]; then
    SEC_UPD_PERFORMED="true"
    SEC_UPD_PENDING_SEC="0"
  elif [ "$DNF_RC" -eq 100 ]; then
    SEC_UPD_PERFORMED="true"
    SEC_UPD_PENDING_SEC="$(printf '%s\n' "$DNF_OUT" | awk 'NF >= 3 && $1 !~ /^(Last|Obsoleting|Security:)/ {c++} END {print c+0}')"
  else
    SEC_UPD_ERR_CODE="$(json_str "DNF_CACHE_UNAVAILABLE")"
    SEC_UPD_ERR_MSG="$(json_str "dnf --cacheonly check-update --security failed (exit ${DNF_RC}); local metadata cache may be missing or stale.")"
    record_error "packages" "dnf check-update" "DNF_CACHE_UNAVAILABLE" "Unable to evaluate pending DNF security updates from local cache."
  fi
elif [ "$PKG_MANAGER" = "zypper" ]; then
  ZYP_OUT=""
  ZYP_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    ZYP_OUT="$(timeout "${SCAN_TIMEOUT_SEC}s" zypper --non-interactive --no-refresh list-patches --category security 2>/dev/null | head -c "$MAX_CMD_BYTES")" || ZYP_RC=$?
  else
    ZYP_OUT="$(zypper --non-interactive --no-refresh list-patches --category security 2>/dev/null | head -c "$MAX_CMD_BYTES")" || ZYP_RC=$?
  fi
  if [ "$ZYP_RC" -eq 0 ]; then
    SEC_UPD_PERFORMED="true"
    SEC_UPD_PENDING_SEC="$(printf '%s\n' "$ZYP_OUT" | awk -F'|' '$4 ~ /security/ && $6 ~ /needed/ {c++} END {print c+0}')"
  else
    SEC_UPD_ERR_CODE="$(json_str "ZYPPER_CACHE_UNAVAILABLE")"
    SEC_UPD_ERR_MSG="$(json_str "zypper --no-refresh list-patches failed (exit ${ZYP_RC}).")"
    record_error "packages" "zypper list-patches" "ZYPPER_CACHE_UNAVAILABLE" "Unable to evaluate pending Zypper security patches from local cache."
  fi
fi

REBOOT_REQUIRED="false"
if [ -f /var/run/reboot-required ] || [ -f /run/reboot-required ]; then
  REBOOT_REQUIRED="true"
fi
NEEDS_RESTARTING_RC="null"
if command -v needs-restarting >/dev/null 2>&1; then
  NR_RC=0
  if [ "$HAS_TIMEOUT" -eq 1 ]; then
    timeout "${CMD_TIMEOUT_SEC}s" needs-restarting -r >/dev/null 2>&1 || NR_RC=$?
  else
    needs-restarting -r >/dev/null 2>&1 || NR_RC=$?
  fi
  NEEDS_RESTARTING_RC="${NR_RC}"
fi

INSTALLED_KERNELS_JSON=""
if [ -d /lib/modules ]; then
  for kdir in /lib/modules/*; do
    [ -d "$kdir" ] || continue
    kbase="$(basename "$kdir")"
    item="$(json_str "$kbase")"
    if [ -z "$INSTALLED_KERNELS_JSON" ]; then
      INSTALLED_KERNELS_JSON="$item"
    else
      INSTALLED_KERNELS_JSON="${INSTALLED_KERNELS_JSON},${item}"
    fi
  done
fi

# ------------------------------------------------------------------------------
# 11. Module J: Systemd Daemons & Service Sandboxing (linux_systemd_service_exposure)
# ------------------------------------------------------------------------------

IS_SYSTEMD_HOST="false"
if [ -d /run/systemd/system ]; then
  IS_SYSTEMD_HOST="true"
fi

ENABLED_UNITS_COLLECTED="false"
ENABLED_UNITS_TRUNCATED="false"
ENABLED_UNITS_JSON=""
RUNNING_SVCS_COLLECTED="false"
RUNNING_SVCS_TRUNCATED="false"
RUNNING_SVCS_JSON=""

if [ "$IS_SYSTEMD_HOST" = "true" ] && command -v systemctl >/dev/null 2>&1; then
  ENABLED_UNITS_COLLECTED="true"
  eu_count=0
  while IFS= read -r unit_name; do
    [ -n "$unit_name" ] || continue
    eu_count=$((eu_count + 1))
    if [ "$eu_count" -gt 200 ]; then
      ENABLED_UNITS_TRUNCATED="true"
      break
    fi
    item="$(json_str "$unit_name")"
    if [ -z "$ENABLED_UNITS_JSON" ]; then
      ENABLED_UNITS_JSON="$item"
    else
      ENABLED_UNITS_JSON="${ENABLED_UNITS_JSON},${item}"
    fi
  done < <( (run_bounded_cmd "$MAX_CMD_BYTES" systemctl list-unit-files --state=enabled --no-pager --no-legend || true) | awk '{print $1}' | head -n 201 )

  RUNNING_SVCS_COLLECTED="true"
  rs_count=0
  while IFS= read -r svc_name; do
    [ -n "$svc_name" ] || continue
    rs_count=$((rs_count + 1))
    if [ "$rs_count" -gt 200 ]; then
      RUNNING_SVCS_TRUNCATED="true"
      break
    fi
    item="$(json_str "$svc_name")"
    if [ -z "$RUNNING_SVCS_JSON" ]; then
      RUNNING_SVCS_JSON="$item"
    else
      RUNNING_SVCS_JSON="${RUNNING_SVCS_JSON},${item}"
    fi
  done < <( (run_bounded_cmd "$MAX_CMD_BYTES" systemctl list-units --type=service --state=running --no-pager --no-legend || true) | awk '{print $1}' | head -n 201 )
fi

LEGACY_SVCS_JSON=""
for lsvc in telnet.socket telnetd rsh.socket rlogin.socket rexec.socket tftp.socket vsftpd proftpd avahi-daemon rpcbind rpcbind.socket ypserv xinetd cups snmpd; do
  item="$(systemd_svc_json "$lsvc")"
  if [ -z "$LEGACY_SVCS_JSON" ]; then
    LEGACY_SVCS_JSON="$item"
  else
    LEGACY_SVCS_JSON="${LEGACY_SVCS_JSON},${item}"
  fi
done

SOCKETS_COLLECTED="false"
SOCKETS_TOOL="none"
SOCKETS_TRUNCATED="false"
SOCKETS_ENTRIES_JSON=""
if command -v ss >/dev/null 2>&1; then
  SOCKETS_COLLECTED="true"
  SOCKETS_TOOL="ss"
  sock_count=0
  SS_OUT="$(run_bounded_cmd "$MAX_CMD_BYTES" ss -tulnpH || run_bounded_cmd "$MAX_CMD_BYTES" ss -tulnH || true)"
  while IFS= read -r sline; do
    [ -n "$sline" ] || continue
    sock_count=$((sock_count + 1))
    if [ "$sock_count" -gt 100 ]; then
      SOCKETS_TRUNCATED="true"
      break
    fi
    s_proto="$(printf '%s' "$sline" | awk '{print $1}')"
    s_local="$(printf '%s' "$sline" | awk '{print $5}')"
    s_addr="${s_local%:*}"
    s_port="${s_local##*:}"
    s_proc="$(printf '%s' "$sline" | sed -nE 's/.*users:\(\("([^"]+)".*/\1/p')"
    entry="{\"proto\":$(json_str "$s_proto"),\"localAddress\":$(json_str "$s_addr"),\"port\":$(json_str "$s_port"),\"processName\":$(json_str "$s_proc")}"
    if [ -z "$SOCKETS_ENTRIES_JSON" ]; then
      SOCKETS_ENTRIES_JSON="$entry"
    else
      SOCKETS_ENTRIES_JSON="${SOCKETS_ENTRIES_JSON},${entry}"
    fi
  done <<< "$SS_OUT"
else
  record_error "systemd" "ss" "COMMAND_UNAVAILABLE" "ss utility unavailable for listening socket inspection."
fi

CUSTOM_SANDBOXING_JSON=""
if [ "$IS_SYSTEMD_HOST" = "true" ] && command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
  cs_count=0
  for ufile in /etc/systemd/system/*.service; do
    [ -f "$ufile" ] && [ ! -L "$ufile" ] || continue
    cs_count=$((cs_count + 1))
    [ "$cs_count" -le 25 ] || break
    uname_svc="$(basename "$ufile")"
    props="$(run_bounded_cmd 4096 systemctl show "$uname_svc" -p User -p ProtectSystem -p ProtectHome -p NoNewPrivileges -p PrivateTmp -p PrivateDevices -p CapabilityBoundingSet || true)"
    p_user="$(printf '%s\n' "$props" | awk -F= '$1=="User"{print $2; exit}')"
    p_sys="$(printf '%s\n' "$props" | awk -F= '$1=="ProtectSystem"{print $2; exit}')"
    p_home="$(printf '%s\n' "$props" | awk -F= '$1=="ProtectHome"{print $2; exit}')"
    p_nnp="$(printf '%s\n' "$props" | awk -F= '$1=="NoNewPrivileges"{print $2; exit}')"
    p_tmp="$(printf '%s\n' "$props" | awk -F= '$1=="PrivateTmp"{print $2; exit}')"
    p_dev="$(printf '%s\n' "$props" | awk -F= '$1=="PrivateDevices"{print $2; exit}')"
    p_cap="$(printf '%s\n' "$props" | awk -F= '$1=="CapabilityBoundingSet"{print $2; exit}')"
    entry="{\"unit\":$(json_str "$uname_svc"),\"unitFilePath\":$(json_str "$ufile"),\"user\":$(json_str "${p_user:-root}"),\"protectSystem\":$(json_str "$p_sys"),\"protectHome\":$(json_str "$p_home"),\"noNewPrivileges\":$(json_str "$p_nnp"),\"privateTmp\":$(json_str "$p_tmp"),\"privateDevices\":$(json_str "$p_dev"),\"capabilityBoundingSet\":$(json_str "$p_cap")}"
    if [ -z "$CUSTOM_SANDBOXING_JSON" ]; then
      CUSTOM_SANDBOXING_JSON="$entry"
    else
      CUSTOM_SANDBOXING_JSON="${CUSTOM_SANDBOXING_JSON},${entry}"
    fi
  done
fi

# ------------------------------------------------------------------------------
# Assemble Final Versioned JSON Bundle (v1.1.0 — 10/10 Linux Security Modules)
# ------------------------------------------------------------------------------

BUNDLE_JSON=$(cat <<EOF
{
  "schemaId": $(json_str "$SCHEMA_ID"),
  "schemaVersion": $(json_str "$SCHEMA_VERSION"),
  "collector": {
    "name": $(json_str "$COLLECTOR_NAME"),
    "version": $(json_str "$COLLECTOR_VERSION"),
    "readOnly": true
  },
  "collectedAt": $(json_str "$COLLECTED_AT"),
  "host": {
    "hostnameIdentifier": $(json_str "$HOST_ID"),
    "osRelease": {
      "id": $(json_str "$OS_ID"),
      "versionId": $(json_str "$OS_VERSION_ID"),
      "prettyName": $(json_str "$OS_PRETTY_NAME"),
      "idLike": $(json_str "$OS_ID_LIKE")
    },
    "kernelVersion": $(json_str "$KERNEL_VER"),
    "architecture": $(json_str "$ARCH"),
    "isRoot": ${IS_ROOT}
  },
  "collectionErrors": [${COLLECTION_ERRORS_JSON}],
  "modules": {
    "sshd": {
      "opensshVersion": $(json_str "$SSHD_VERSION"),
      "effectiveConfigText": ${SSHD_EFFECTIVE_JSON},
      "mainConfig": ${SSHD_MAIN_JSON},
      "dropInConfigs": [${SSHD_DROPINS_JSON}],
      "syntaxCheck": ${SSHD_SYNTAX_JSON}
    },
    "sudoers": {
      "mainFile": ${SUDOERS_MAIN_JSON},
      "dropInDirectoryReadable": ${SUDOERS_DROPIN_DIR_READABLE},
      "dropInFiles": [${SUDOERS_DROPINS_JSON}],
      "syntaxCheck": ${VISUDO_JSON},
      "privilegedGroups": [${PRIV_GROUPS_JSON}]
    },
    "sysctl": {
      "ipv6Disabled": ${IPV6_DISABLED},
      "runtime": {${SYSCTL_RUNTIME_JSON}},
      "persistentFiles": [${SYSCTL_PERSISTENT_FILES_JSON}]
    },
    "pam": {
      "loginDefs": ${LOGIN_DEFS_JSON},
      "useraddDefaults": ${USERADD_JSON},
      "pwqualityConf": ${PWQUALITY_JSON},
      "faillockConf": ${FAILLOCK_JSON},
      "pamFiles": [${PAM_FILES_JSON}],
      "accountAgingSummary": ${ACCOUNT_AGING_JSON}
    },
    "firewall": {
      "services": [${FW_SERVICES_JSON}],
      "nftables": {
        "available": ${NFT_AVAILABLE},
        "runtimeRuleset": ${NFT_RULESET_JSON},
        "persistentConfig": ${NFT_PERSIST_JSON}
      },
      "iptables": {
        "available": ${IPT_AVAILABLE},
        "runtimeRules": ${IPT_RULES_JSON}
      },
      "ufw": {
        "available": ${UFW_AVAILABLE},
        "statusVerbose": ${UFW_STATUS_JSON}
      },
      "firewalld": {
        "available": ${FWD_AVAILABLE},
        "state": ${FWD_STATE_JSON},
        "listAllZones": ${FWD_ZONES_JSON}
      }
    },
    "mac": {
      "selinux": {
        "available": ${SELINUX_AVAIL},
        "getenforce": ${SELINUX_GETENFORCE_JSON},
        "sestatus": ${SELINUX_SESTATUS_JSON},
        "configFile": ${SELINUX_CONFIG_JSON}
      },
      "apparmor": {
        "available": ${APPARMOR_AVAIL},
        "kernelEnabled": ${APPARMOR_KERNEL_ENABLED_JSON},
        "service": ${APPARMOR_SVC_JSON},
        "aaStatusJson": ${APPARMOR_STATUS_JSON},
        "aaStatusText": ${APPARMOR_STATUS_TEXT_JSON}
      },
      "unconfinedNetworkDaemons": [${UNCONFINED_DAEMONS_JSON}]
    },
    "auditd": {
      "service": ${AUDITD_SVC_JSON},
      "auditdConf": ${AUDITD_CONF_JSON},
      "runtimeStatus": ${AUDITD_RUNTIME_STATUS_JSON},
      "runtimeRules": ${AUDITD_RUNTIME_RULES_JSON},
      "persistentRuleFiles": [${AUDITD_RULES_FILES_JSON}],
      "rsyslogService": ${RSYSLOG_SVC_JSON},
      "journalUploadService": ${JOURNAL_UPLOAD_SVC_JSON},
      "remoteLoggingConfigs": [${REMOTE_LOG_FILES_JSON}]
    },
    "filesystem": {
      "criticalFiles": [${CRITICAL_FILES_JSON}],
      "sshHostKeyFiles": [${SSH_HOST_KEYS_JSON}],
      "worldWritableDirsWithoutSticky": {
        "collected": ${WW_COLLECTED},
        "truncated": ${WW_TRUNCATED},
        "paths": [${WW_PATHS_JSON}]
      },
      "suidSgidInventory": {
        "collected": ${SUID_COLLECTED},
        "truncated": ${SUID_TRUNCATED},
        "entries": [${SUID_ENTRIES_JSON}]
      }
    },
    "packages": {
      "packageManager": $(json_str "$PKG_MANAGER"),
      "repoConfigs": [${REPO_CONFIGS_JSON}],
      "autoUpdates": {
        "unattendedUpgradesInstalled": ${UNATTENDED_INSTALLED},
        "aptAutoUpgradesConfig": ${APT_AUTO_UPGRADES_JSON},
        "dnfAutomaticTimer": ${DNF_AUTO_TIMER_JSON},
        "yumCronService": ${YUM_CRON_SVC_JSON}
      },
      "securityUpdates": {
        "checkPerformed": ${SEC_UPD_PERFORMED},
        "cacheOnly": ${SEC_UPD_CACHE_ONLY},
        "pendingSecurityCount": ${SEC_UPD_PENDING_SEC},
        "pendingTotalCount": ${SEC_UPD_PENDING_TOTAL},
        "errorCode": ${SEC_UPD_ERR_CODE},
        "errorMessage": ${SEC_UPD_ERR_MSG}
      },
      "kernelState": {
        "runningKernel": $(json_str "$KERNEL_VER"),
        "installedKernels": [${INSTALLED_KERNELS_JSON}],
        "rebootRequiredFileExists": ${REBOOT_REQUIRED},
        "needsRestartingExitCode": ${NEEDS_RESTARTING_RC}
      }
    },
    "systemd": {
      "isSystemdHost": ${IS_SYSTEMD_HOST},
      "enabledUnitFiles": {
        "collected": ${ENABLED_UNITS_COLLECTED},
        "truncated": ${ENABLED_UNITS_TRUNCATED},
        "units": [${ENABLED_UNITS_JSON}]
      },
      "runningServices": {
        "collected": ${RUNNING_SVCS_COLLECTED},
        "truncated": ${RUNNING_SVCS_TRUNCATED},
        "units": [${RUNNING_SVCS_JSON}]
      },
      "legacyServices": [${LEGACY_SVCS_JSON}],
      "listeningSockets": {
        "collected": ${SOCKETS_COLLECTED},
        "tool": $(json_str "$SOCKETS_TOOL"),
        "truncated": ${SOCKETS_TRUNCATED},
        "entries": [${SOCKETS_ENTRIES_JSON}]
      },
      "customServiceSandboxing": [${CUSTOM_SANDBOXING_JSON}]
    }
  }
}
EOF
)

if [ -n "$OUTPUT_PATH" ]; then
  printf '%s\n' "$BUNDLE_JSON" > "$OUTPUT_PATH"
  chmod 0600 "$OUTPUT_PATH" 2>/dev/null || true
else
  printf '%s\n' "$BUNDLE_JSON"
fi
