#!/usr/bin/env bash
set -euo pipefail

# Colors for terminal formatting
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
MAGENTA='\033[0;35m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${CYAN}${BOLD}═════════════════════════════════════════════════════════════════════════${NC}"
echo -e "  ${GREEN}${BOLD}🛡️  HECATE ENTERPRISE SOFTWARE HSM & GUARD POINT AGENT DEMO (v0.4.0)${NC}"
echo -e "${CYAN}${BOLD}═════════════════════════════════════════════════════════════════════════${NC}\n"

# 1. Binary Detection / Build
echo -e "${YELLOW}[Step 1/16] Locating Hecate Core & Agent binaries...${NC}"

FORCE_BUILD=false
if [[ "$*" == *"--build"* ]] || [[ "$*" == *"--rebuild"* ]]; then
    FORCE_BUILD=true
fi

CORE_BIN=""
AGENT_BIN=""

if [ "$FORCE_BUILD" = false ]; then
    if [ -x "./target/release/hecate-core" ] && [ -x "./target/release/hecate-agent" ]; then
        CORE_BIN="./target/release/hecate-core"
        AGENT_BIN="./target/release/hecate-agent"
        echo -e "  ${GREEN}✓ Found workspace release binaries in ./target/release:${NC}"
    elif [ -x "./target/debug/hecate-core" ] && [ -x "./target/debug/hecate-agent" ]; then
        CORE_BIN="./target/debug/hecate-core"
        AGENT_BIN="./target/debug/hecate-agent"
        echo -e "  ${GREEN}✓ Found workspace debug binaries in ./target/debug:${NC}"
    elif command -v hecate-core &>/dev/null && command -v hecate-agent &>/dev/null; then
        CORE_BIN=$(command -v hecate-core)
        AGENT_BIN=$(command -v hecate-agent)
        echo -e "  ${GREEN}✓ Found installed binaries in PATH:${NC}"
    elif [ -x "$HOME/.cargo/bin/hecate-core" ] && [ -x "$HOME/.cargo/bin/hecate-agent" ]; then
        CORE_BIN="$HOME/.cargo/bin/hecate-core"
        AGENT_BIN="$HOME/.cargo/bin/hecate-agent"
        echo -e "  ${GREEN}✓ Found installed binaries in ~/.cargo/bin:${NC}"
    fi
fi

if [ -z "$CORE_BIN" ] || [ -z "$AGENT_BIN" ]; then
    echo -e "  ${CYAN}Building fresh workspace binaries with cargo build...${NC}"
    cargo build --quiet
    CORE_BIN="./target/debug/hecate-core"
    AGENT_BIN="./target/debug/hecate-agent"
    echo -e "  ${GREEN}✓ Built debug binaries:${NC}"
fi
echo -e "    • Core:  ${CYAN}$CORE_BIN${NC} ($($CORE_BIN --version))"
echo -e "    • Agent: ${CYAN}$AGENT_BIN${NC} ($($AGENT_BIN --version))"

# Sandbox Directories
DEMO_DIR="/tmp/hecate_demo_sandbox"
CORE_DATA="$DEMO_DIR/core_data"
RESTORED_DATA="$DEMO_DIR/restored_core_data"
AGENT_DATA="$DEMO_DIR/agent_data"
GUARD_TARGET="$DEMO_DIR/secure_mount"
GUARD_BACKING="$DEMO_DIR/backing_store"

rm -rf "$DEMO_DIR"
mkdir -p "$CORE_DATA" "$RESTORED_DATA" "$AGENT_DATA" "$GUARD_TARGET" "$GUARD_BACKING"

export HECATE_MASTER_PASSPHRASE="EnterpriseMasterPassphrase2026!"
export HECATE_BACKUP_PASSPHRASE="DisasterRecoveryBundlePass2026!"

CORE_PID=""
cleanup() {
    if [ -n "$CORE_PID" ]; then
        kill "$CORE_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# 2. Initialize Core Software HSM with Shamir 3-of-5 DR Key Shares
echo -e "\n${YELLOW}[Step 2/16] Initializing Software HSM & Shamir 3-of-5 Master Key Custody...${NC}"
INIT_OUTPUT=$($CORE_BIN --data-dir "$CORE_DATA" init --shares 5 --threshold 3 --passphrase "$HECATE_MASTER_PASSPHRASE")
echo "$INIT_OUTPUT"

# Capture 3 of the 5 Shamir recovery shares for the Step 15 quorum ceremony
SHARES=$(echo "$INIT_OUTPUT" | sed 's/\x1b\[[0-9;]*m//g' | grep -o 'HCT-SHR-[^ ]*' | head -n 3)
SHARE_1=$(echo "$SHARES" | sed -n '1p')
SHARE_2=$(echo "$SHARES" | sed -n '2p')
SHARE_3=$(echo "$SHARES" | sed -n '3p')

# 3. Multi-Algorithm & Multi-Version HSM Key Lifecycle Management
echo -e "\n${YELLOW}[Step 3/16] Creating Multi-Algorithm Keys (AES-256-GCM, ChaCha20, HMAC) & Rotating KEK...${NC}"
KEY_OUTPUT=$($CORE_BIN --data-dir "$CORE_DATA" key create --alias "prod-db-kek" --key-type aes256gcm)
echo "$KEY_OUTPUT"
KEY_ID=$(echo "$KEY_OUTPUT" | sed 's/\x1b\[[0-9;]*m//g' | grep -o 'ID: [^,]*' | awk '{print $2}')

CHACHA_OUTPUT=$($CORE_BIN --data-dir "$CORE_DATA" key create --alias "edge-stream-kek" --key-type chacha20poly1305)
echo "$CHACHA_OUTPUT"
CHACHA_ID=$(echo "$CHACHA_OUTPUT" | sed 's/\x1b\[[0-9;]*m//g' | grep -o 'ID: [^,]*' | awk '{print $2}')

HMAC_OUTPUT=$($CORE_BIN --data-dir "$CORE_DATA" key create --alias "webhook-hmac-key" --key-type hmacsha256)
echo "$HMAC_OUTPUT"

$CORE_BIN --data-dir "$CORE_DATA" key rotate --id "$KEY_ID"
$CORE_BIN --data-dir "$CORE_DATA" key info --id "$KEY_ID"
$CORE_BIN --data-dir "$CORE_DATA" key deactivate --id "$CHACHA_ID"
$CORE_BIN --data-dir "$CORE_DATA" key list

# 4. Guard Point Policy Definition + Granular Rule
echo -e "\n${YELLOW}[Step 4/16] Configuring Guard Point Policy with Root-Containment, UID & Granular Rules...${NC}"
CURRENT_UID=$(id -u)
$CORE_BIN --data-dir "$CORE_DATA" policy add \
    --id "gp-prod-db" \
    --name "Production Database Guard Point" \
    --target-path "$GUARD_TARGET" \
    --backing-path "$GUARD_BACKING" \
    --key-id "$KEY_ID" \
    --deny-root \
    --uids "$CURRENT_UID,1000" \
    --binary-hashes "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

$CORE_BIN --data-dir "$CORE_DATA" policy add-rule \
    --policy-id "gp-prod-db" \
    --rule-id "rule-audit-gid" \
    --subject-type gid \
    --identifier "$(id -g)" \
    --action read

$CORE_BIN --data-dir "$CORE_DATA" policy list

# 5. Start Hecate Core gRPC Server over TLS + Prometheus Metrics
echo -e "\n${YELLOW}[Step 5/16] Launching Hecate Core gRPC Management Server (TLS + Prometheus Metrics)...${NC}"
$CORE_BIN --data-dir "$CORE_DATA" server --listen 127.0.0.1:50051 --metrics-addr 127.0.0.1:9190 --tls &
CORE_PID=$!
sleep 1

# 6. Generate One-Time Enrollment Token (OTET)
echo -e "\n${YELLOW}[Step 6/16] Generating Agent One-Time Enrollment Token (OTET)...${NC}"
TOKEN_OUTPUT=$($CORE_BIN --data-dir "$CORE_DATA" agent token --hostname "node-prod-01")
echo "$TOKEN_OUTPUT"
TOKEN=$(echo "$TOKEN_OUTPUT" | sed 's/\x1b\[[0-9;]*m//g' | grep "Token: " | awk '{print $2}')

# 7. Enroll Agent over HTTPS/TLS with Local CSR Generation
echo -e "\n${YELLOW}[Step 7/16] Enrolling Agent over TLS with Local CSR (Private Key Never Leaves Agent)...${NC}"
ENROLL_OUTPUT=$($AGENT_BIN --config-dir "$AGENT_DATA" enroll \
    --core "https://127.0.0.1:50051" \
    --token "$TOKEN" \
    --ca-cert "$CORE_DATA/ca.pem")
echo "$ENROLL_OUTPUT"
AGENT_ID=$(echo "$ENROLL_OUTPUT" | sed 's/\x1b\[[0-9;]*m//g' | grep "Assigned Agent ID:" | awk '{print $4}')

# 8. Synchronize Policies with Ed25519 Signature Verification
echo -e "\n${YELLOW}[Step 8/16] Agent Running Policy Sync & Ed25519 Signature Verification...${NC}"
$AGENT_BIN --config-dir "$AGENT_DATA" run --once

# 9. Verify Agent Status & Active Guard Points
echo -e "\n${YELLOW}[Step 9/16] Checking Agent Status, mTLS Key Custody & Synchronized Guard Points...${NC}"
$AGENT_BIN --config-dir "$AGENT_DATA" status

# 10. Guard Point 3-Tier HSM File Encryption (HECATE_GUARD_V3) Across Live KEK Rotation
echo -e "\n${YELLOW}[Step 10/16] Demonstrating 3-Tier Core HSM File Protection (V3) Across KEK Rotation...${NC}"
SAMPLE_FILE="$GUARD_TARGET/financial_records.csv"
ENCRYPTED_V3="$GUARD_BACKING/financial_records.v3.enc"
RESTORED_V3="$GUARD_TARGET/financial_records_v3_decrypted.csv"

cat <<'EOF' > "$SAMPLE_FILE"
customer_id,name,balance,card_number
1001,Alice Smith,54000.50,4111-2222-3333-4444
1002,Bob Jones,128500.00,5500-0000-0000-9999
EOF

echo -e "  ${CYAN}Plaintext Payload:${NC}"
cat "$SAMPLE_FILE"

$AGENT_BIN --config-dir "$AGENT_DATA" protect \
    --source "$SAMPLE_FILE" \
    --dest "$ENCRYPTED_V3" \
    --key-id "$KEY_ID" \
    --use-core

echo -e "\n  ${CYAN}Rotating KEK in HSM (v2 -> v3) while V3 file remains encrypted under v2...${NC}"
$CORE_BIN --data-dir "$CORE_DATA" key rotate --id "$KEY_ID"

$AGENT_BIN --config-dir "$AGENT_DATA" unprotect \
    --source "$ENCRYPTED_V3" \
    --dest "$RESTORED_V3"

diff -u "$SAMPLE_FILE" "$RESTORED_V3" && echo -e "  ${GREEN}✓ V3 HSM-wrapped file decrypted cleanly even after KEK rotation!${NC}"

# Also verify V2 offline passphrase mode
ENCRYPTED_V2="$GUARD_BACKING/financial_records.v2.enc"
RESTORED_V2="$GUARD_TARGET/financial_records_v2_decrypted.csv"
$AGENT_BIN --config-dir "$AGENT_DATA" protect \
    --source "$SAMPLE_FILE" \
    --dest "$ENCRYPTED_V2" \
    --key-id "$KEY_ID" \
    --passphrase "OfflineGuardPass2026!"
$AGENT_BIN --config-dir "$AGENT_DATA" unprotect \
    --source "$ENCRYPTED_V2" \
    --dest "$RESTORED_V2" \
    --passphrase "OfflineGuardPass2026!"
diff -u "$SAMPLE_FILE" "$RESTORED_V2" && echo -e "  ${GREEN}✓ V2 offline passphrase envelope verified identically!${NC}"

# 11. Guard Point Policy-Enforced Process Execution
echo -e "\n${YELLOW}[Step 11/16] Guard Point Authorized Command Execution ('hecate-agent exec')...${NC}"
$AGENT_BIN --config-dir "$AGENT_DATA" exec \
    --path "$GUARD_TARGET" \
    ls -- -lh "$GUARD_TARGET"

# 12. Compliance Dashboard, Prometheus Telemetry & Filtered JSON Audit Ledger
echo -e "\n${YELLOW}[Step 12/16] Reviewing Compliance Posture, Prometheus Metrics & Filtered Audit Ledger...${NC}"
$CORE_BIN --data-dir "$CORE_DATA" compliance
$CORE_BIN --data-dir "$CORE_DATA" agent list
METRICS_OUT=$($CORE_BIN --data-dir "$CORE_DATA" metrics)
printf '%s\n' "$METRICS_OUT" | awk 'NR<=12'
$CORE_BIN --data-dir "$CORE_DATA" audit --action CLI_ROTATE_KEY --json

# 13. Agent Revocation Lifecycle
echo -e "\n${YELLOW}[Step 13/16] Revoking Agent Certificate & Verifying Revocation State...${NC}"
$CORE_BIN --data-dir "$CORE_DATA" agent revoke --id "$AGENT_ID" --reason "End of node lifecycle"
$CORE_BIN --data-dir "$CORE_DATA" agent list

# 14. Full Disaster Recovery Encrypted Backup & Clean-Room Restore
echo -e "\n${YELLOW}[Step 14/16] Full Disaster Recovery Snapshot & Clean-Room Restoration...${NC}"
BACKUP_ARCHIVE="$DEMO_DIR/hecate_dr_backup.hct"
$CORE_BIN --data-dir "$CORE_DATA" backup create --out "$BACKUP_ARCHIVE" --passphrase "$HECATE_BACKUP_PASSPHRASE"
$CORE_BIN --data-dir "$RESTORED_DATA" backup restore --file "$BACKUP_ARCHIVE" --passphrase "$HECATE_BACKUP_PASSPHRASE"
echo -e "  ${CYAN}Verifying restored keys & audit chain in clean directory:${NC}"
$CORE_BIN --data-dir "$RESTORED_DATA" key list
$CORE_BIN --data-dir "$RESTORED_DATA" audit --action CLI_REVOKE_AGENT

# 15. Shamir 3-of-5 Quorum Verification & Master Key Reconstruction Ceremony
echo -e "\n${YELLOW}[Step 15/16] Shamir 3-of-5 Quorum Share Verification & Master Key Reconstruction...${NC}"
$CORE_BIN --data-dir "$RESTORED_DATA" recovery verify-share --share "$SHARE_1"
$CORE_BIN --data-dir "$RESTORED_DATA" recovery reconstruct \
    --shares "$SHARE_1,$SHARE_2,$SHARE_3" \
    --new-passphrase "RekeyedPostRecoveryPass2026!"
HECATE_MASTER_PASSPHRASE="RekeyedPostRecoveryPass2026!" $CORE_BIN --data-dir "$RESTORED_DATA" key list

# 16. Shell Completion Generation Check
echo -e "\n${YELLOW}[Step 16/16] Verifying Shell Completion Generation (Core & Agent)...${NC}"
CORE_COMP=$($CORE_BIN completions bash)
AGENT_COMP=$($AGENT_BIN completions bash)
printf '%s\n' "$CORE_COMP" | awk 'NR<=3'
printf '%s\n' "$AGENT_COMP" | awk 'NR<=3'

echo -e "\n${GREEN}${BOLD}═════════════════════════════════════════════════════════════════════════${NC}"
echo -e "  ${GREEN}${BOLD}✓ ALL 16 HECATE VAULT v0.4.0 FEATURES EXECUTED & VERIFIED!${NC}"
echo -e "  ${CYAN}Tip: Launch the interactive terminal dashboard anytime with:${NC}"
echo -e "       ${BOLD}HECATE_MASTER_PASSPHRASE=\"$HECATE_MASTER_PASSPHRASE\" $CORE_BIN --data-dir $CORE_DATA tui${NC}"
echo -e "${GREEN}${BOLD}═════════════════════════════════════════════════════════════════════════${NC}"
