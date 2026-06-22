#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "============================================"
echo "  Wazuh + OpenCTI Docker Setup (HTTPS)"
echo "============================================"
echo

# --- Helpers ---
generate_uuid() {
    python3 -c "import uuid; print(uuid.uuid4())" 2>/dev/null \
        || cat /proc/sys/kernel/random/uuid 2>/dev/null \
        || uuidgen
}
generate_password() {
    head -c 48 /dev/urandom | base64 | tr -d '/+=' | head -c "${1:-24}"
}
# Wazuh 4.14+ requires passwords with upper, lower, digit, and special chars
generate_wazuh_password() {
    echo "$(generate_password 14)@Wz1!"
}

# ------------------------------------------
# 1. Prerequisites
# ------------------------------------------
echo "[1/9] Checking prerequisites..."
command -v docker &>/dev/null || { echo "ERROR: docker not found." >&2; exit 1; }
docker compose version &>/dev/null || { echo "ERROR: docker compose not found." >&2; exit 1; }
command -v openssl &>/dev/null || { echo "ERROR: openssl not found." >&2; exit 1; }
echo "  OK"

# ------------------------------------------
# 2. Kernel parameters
# ------------------------------------------
echo "[2/9] Checking kernel parameters..."
MAP_COUNT=$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)
if [ "$MAP_COUNT" -lt 262144 ]; then
    echo "  ERROR: vm.max_map_count=$MAP_COUNT (need >=262144)."
    echo "  Run: sudo sysctl -w vm.max_map_count=1048575"
    exit 1
fi
echo "  vm.max_map_count=$MAP_COUNT (OK)"

# ------------------------------------------
# 3. Generate .env
# ------------------------------------------
echo "[3/9] Generating .env..."
if [ -f .env ]; then
    echo "  .env exists, skipping. Delete it to regenerate."
else
    WAZUH_INDEXER_PASSWORD=$(generate_wazuh_password)
    WAZUH_API_PASSWORD=$(generate_wazuh_password)
    WAZUH_DASHBOARD_PASSWORD=$(generate_wazuh_password)
    OPENCTI_ADMIN_PASSWORD=$(generate_password 20)
    OPENCTI_ADMIN_TOKEN=$(generate_uuid)
    MINIO_ROOT_PASSWORD=$(generate_password 20)
    RABBITMQ_DEFAULT_PASS=$(generate_password 20)
    ELASTIC_PASSWORD=$(generate_password 20)
    REDIS_PASSWORD=$(generate_password 20)
    OPENCTI_HEALTH_KEY=$(generate_password 16)
    SHUFFLE_DEFAULT_PASSWORD=$(generate_password 20)
    SHUFFLE_DEFAULT_APIKEY=$(generate_uuid)
    SHUFFLE_ENCRYPTION_MODIFIER=$(generate_password 32)

    cat > .env << ENVEOF
# ==========================================
# Wazuh + OpenCTI Configuration
# ==========================================

# --- Wazuh ---
WAZUH_VERSION=4.14.4
WAZUH_CERTS_GENERATOR_VERSION=0.0.2
WAZUH_INDEXER_PASSWORD=${WAZUH_INDEXER_PASSWORD}
WAZUH_API_PASSWORD=${WAZUH_API_PASSWORD}
WAZUH_DASHBOARD_PASSWORD=${WAZUH_DASHBOARD_PASSWORD}

# --- OpenCTI ---
OPENCTI_VERSION=6.9.28
OPENCTI_BASE_URL=https://localhost:8443
OPENCTI_ADMIN_EMAIL=admin@opencti.io
OPENCTI_ADMIN_PASSWORD=${OPENCTI_ADMIN_PASSWORD}
OPENCTI_ADMIN_TOKEN=${OPENCTI_ADMIN_TOKEN}
OPENCTI_PORT=8443
OPENCTI_HEALTH_KEY=${OPENCTI_HEALTH_KEY}

# --- Elasticsearch (for OpenCTI) ---
ELASTICSEARCH_VERSION=8.19.13
ELASTIC_MEMORY_SIZE=3G
ELASTIC_PASSWORD=${ELASTIC_PASSWORD}

# --- Redis ---
REDIS_VERSION=7.4
REDIS_PASSWORD=${REDIS_PASSWORD}

# --- RabbitMQ ---
RABBITMQ_VERSION=4.2.5-management
RABBITMQ_DEFAULT_USER=opencti
RABBITMQ_DEFAULT_PASS=${RABBITMQ_DEFAULT_PASS}

# --- MinIO ---
MINIO_VERSION=RELEASE.2025-09-07T16-13-09Z
MINIO_ROOT_USER=opencti
MINIO_ROOT_PASSWORD=${MINIO_ROOT_PASSWORD}

# --- Internal Connector IDs ---
CONNECTOR_EXPORT_FILE_STIX_ID=$(generate_uuid)
CONNECTOR_EXPORT_FILE_CSV_ID=$(generate_uuid)
CONNECTOR_IMPORT_FILE_STIX_ID=$(generate_uuid)
CONNECTOR_IMPORT_DOCUMENT_ID=$(generate_uuid)

# --- Threat Intel Connector IDs (free, no API key) ---
CONNECTOR_MITRE_ID=$(generate_uuid)
CONNECTOR_OPENCTI_DATASETS_ID=$(generate_uuid)
CONNECTOR_URLHAUS_ID=$(generate_uuid)
CONNECTOR_CISA_KEV_ID=$(generate_uuid)
CONNECTOR_THREATFOX_ID=$(generate_uuid)
CONNECTOR_VXVAULT_ID=$(generate_uuid)
CONNECTOR_DISARM_ID=$(generate_uuid)

# --- Wazuh-OpenCTI Integration ---
WAZUH_CONNECTOR_VERSION=0.3.0
CONNECTOR_WAZUH_ID=$(generate_uuid)

# --- Optional: API-Key Connectors (uncomment and fill to enable) ---
# Start with: docker compose --profile alienvault --profile abuseipdb --profile cve up -d
#ALIENVAULT_API_KEY=
#CONNECTOR_ALIENVAULT_ID=$(generate_uuid)
#ABUSEIPDB_API_KEY=
#CONNECTOR_ABUSEIPDB_ID=$(generate_uuid)
#CVE_API_KEY=
#CONNECTOR_CVE_ID=$(generate_uuid)

# --- Shuffle SOAR ---
SHUFFLE_VERSION=v2.2.0
SHUFFLE_OPENSEARCH_VERSION=2.19.2
SHUFFLE_DEFAULT_USERNAME=admin
SHUFFLE_DEFAULT_PASSWORD=${SHUFFLE_DEFAULT_PASSWORD}
SHUFFLE_DEFAULT_APIKEY=${SHUFFLE_DEFAULT_APIKEY}
SHUFFLE_ENCRYPTION_MODIFIER=${SHUFFLE_ENCRYPTION_MODIFIER}
SHUFFLE_PORT=3443

# --- Monitoring (optional, activate with: docker compose --profile monitoring up -d) ---
PROMETHEUS_VERSION=v3.11.0
CADVISOR_VERSION=v0.56.2
GRAFANA_VERSION=12.4.2
GRAFANA_ADMIN_PASSWORD=$(generate_password 16)
GRAFANA_PORT=4443

# --- Suricata Network IDS (optional, activate with: docker compose --profile suricata up -d) ---
#SURICATA_VERSION=7.0.10      # Defaults to 7.0.10 if unset

# --- Notifications (optional) ---
SMTP_HOSTNAME=localhost       # Change to real SMTP server for email alerts
#SMTP_AUTH_USER=             # Uncomment if SMTP requires authentication
#SMTP_AUTH_PASS=
ALERT_EMAIL_FROM=wazuh@localhost
ALERT_EMAIL_TO=soc@localhost  # Change to real SOC team email
#SLACK_WEBHOOK_URL=           # Uncomment and set for Slack notifications

# --- Nginx hostname (used for self-signed cert CN and SAN) ---
OPENCTI_HOSTNAME=localhost
ENVEOF
    chmod 600 .env
    echo "  Generated with random passwords and UUIDs."
fi

# ------------------------------------------
# 4. Source .env and generate config files
# ------------------------------------------
echo "[4/9] Generating config files..."
set -a; source .env; set +a

# --- Generate bcrypt hashes for Wazuh indexer internal users ---
echo "  Generating bcrypt hashes (pulling indexer image if needed)..."
generate_hash() {
    docker run --rm "wazuh/wazuh-indexer:${WAZUH_VERSION}" \
        bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$1" 2>/dev/null \
        | grep '^\$2'
}
ADMIN_HASH=$(generate_hash "$WAZUH_INDEXER_PASSWORD")
DASHBOARD_HASH=$(generate_hash "$WAZUH_DASHBOARD_PASSWORD")

if [ -z "$ADMIN_HASH" ] || [ -z "$DASHBOARD_HASH" ]; then
    echo "  ERROR: Bcrypt hash generation failed." >&2
    echo "  Ensure Docker can pull wazuh/wazuh-indexer:${WAZUH_VERSION}" >&2
    exit 1
fi

# --- internal_users.yml ---
cat > config/wazuh_indexer/internal_users.yml << IUEOF
---
_meta:
  type: "internalusers"
  config_version: 2
admin:
  hash: "${ADMIN_HASH}"
  reserved: true
  backend_roles:
    - "admin"
  description: "Admin user"
kibanaserver:
  hash: "${DASHBOARD_HASH}"
  reserved: true
  description: "Wazuh dashboard user"
IUEOF

# --- wazuh.yml (dashboard plugin config) ---
cat > config/wazuh_dashboard/wazuh.yml << WYEOF
hosts:
  - default:
      url: https://wazuh.manager
      port: 55000
      username: wazuh-wui
      password: ${WAZUH_API_PASSWORD}
      run_as: false
WYEOF

# --- wazuh_manager.conf (with real OpenCTI token) ---
mkdir -p config/wazuh_cluster
WAZUH_CLUSTER_KEY=$(openssl rand -hex 16)
# Only enable email notifications when a real SMTP server is configured. The
# default SMTP_HOSTNAME=localhost has no MTA, so leaving notifications on would
# spam integratord/maild with delivery errors. Gate it like the Slack block.
if [ "${SMTP_HOSTNAME:-localhost}" != "localhost" ]; then
    EMAIL_NOTIFICATION=yes
else
    EMAIL_NOTIFICATION=no
fi
cat > config/wazuh_cluster/wazuh_manager.conf << WMEOF
<ossec_config>
  <global>
    <jsonout_output>yes</jsonout_output>
    <alerts_log>yes</alerts_log>
    <logall>yes</logall>
    <logall_json>yes</logall_json>
    <email_notification>${EMAIL_NOTIFICATION}</email_notification>
    <smtp_server>${SMTP_HOSTNAME}</smtp_server>
    <email_from>${ALERT_EMAIL_FROM}</email_from>
    <email_to>${ALERT_EMAIL_TO}</email_to>
    <agents_disconnection_time>10m</agents_disconnection_time>
    <agents_disconnection_alert_time>0</agents_disconnection_alert_time>
  </global>

  <alerts>
    <log_alert_level>3</log_alert_level>
    <email_alert_level>12</email_alert_level>
  </alerts>

  <logging>
    <log_format>plain</log_format>
  </logging>

  <remote>
    <connection>secure</connection>
    <port>1514</port>
    <protocol>tcp</protocol>
    <queue_size>131072</queue_size>
  </remote>

  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>udp</protocol>
    <allowed-ips>0.0.0.0/0</allowed-ips>
  </remote>

  <rootcheck>
    <disabled>no</disabled>
    <check_files>yes</check_files>
    <check_trojans>yes</check_trojans>
    <check_dev>yes</check_dev>
    <check_sys>yes</check_sys>
    <check_pids>yes</check_pids>
    <check_ports>yes</check_ports>
    <check_if>yes</check_if>
    <frequency>43200</frequency>
    <rootkit_files>etc/rootcheck/rootkit_files.txt</rootkit_files>
    <rootkit_trojans>etc/rootcheck/rootkit_trojans.txt</rootkit_trojans>
  </rootcheck>

  <syscheck>
    <disabled>no</disabled>
    <frequency>43200</frequency>
    <scan_on_start>yes</scan_on_start>
    <directories>/etc,/usr/bin,/usr/sbin</directories>
    <directories>/bin,/sbin,/boot</directories>
  </syscheck>

  <sca>
    <enabled>yes</enabled>
    <scan_on_start>yes</scan_on_start>
    <interval>12h</interval>
    <skip_nfs>yes</skip_nfs>
  </sca>

  <vulnerability-detection>
    <enabled>yes</enabled>
    <index-status>yes</index-status>
    <feed-update-interval>60m</feed-update-interval>
  </vulnerability-detection>

  <ruleset>
    <decoder_dir>ruleset/decoders</decoder_dir>
    <decoder_dir>etc/decoders</decoder_dir>
    <rule_dir>ruleset/rules</rule_dir>
    <rule_dir>etc/rules</rule_dir>
    <list>etc/lists/audit-keys</list>
    <list>etc/lists/amazon/aws-eventnames</list>
    <list>etc/lists/security-eventchannel</list>
  </ruleset>

  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/active-responses.log</location>
  </localfile>

  <rule_test>
    <enabled>yes</enabled>
    <threads>1</threads>
    <max_sessions>64</max_sessions>
    <session_timeout>15m</session_timeout>
  </rule_test>

  <!-- Active Response: auto-block source IPs on high-severity threats -->
  <command>
    <name>firewall-drop</name>
    <executable>firewall-drop</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>

  <command>
    <name>host-deny</name>
    <executable>host-deny</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>

  <!-- Block source IP for 30 minutes only on a CONFIRMED OpenCTI IOC match
       (rules 100212/100213, level 12). The <level> filter excludes the level-10
       "possible/related/partial" rules 100214/100215 so uncertain matches do
       not auto-block. -->
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_group>opencti_alert</rules_group>
    <level>12</level>
    <timeout>1800</timeout>
  </active-response>

  <!-- Block source IP for 1 hour on repeated authentication failures (brute force) -->
  <active-response>
    <command>host-deny</command>
    <location>local</location>
    <rules_id>5763</rules_id>
    <timeout>3600</timeout>
  </active-response>

  <!-- Block source IP for 1 hour on Stormshield brute force detection -->
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>103009</rules_id>
    <timeout>3600</timeout>
  </active-response>

  <!-- Block source IP for 30 minutes on high-severity IDS/firewall alerts (level 10+) -->
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_group>ids</rules_group>
    <level>10</level>
    <timeout>1800</timeout>
  </active-response>

  <auth>
    <disabled>no</disabled>
    <port>1515</port>
    <use_source_ip>no</use_source_ip>
    <purge>yes</purge>
    <use_password>no</use_password>
    <ciphers>HIGH:!ADH:!EXP:!MD5:!RC4:!3DES:!CAMELLIA:@STRENGTH</ciphers>
    <ssl_auto_negotiate>no</ssl_auto_negotiate>
  </auth>

  <cluster>
    <name>wazuh</name>
    <node_name>wazuh-manager</node_name>
    <node_type>master</node_type>
    <key>${WAZUH_CLUSTER_KEY}</key>
    <port>1516</port>
    <bind_addr>0.0.0.0</bind_addr>
    <nodes>
      <node>wazuh-manager</node>
    </nodes>
    <hidden>no</hidden>
    <disabled>yes</disabled>
  </cluster>

WMEOF

# Append the integration block with the real token (variable substitution)
cat >> config/wazuh_cluster/wazuh_manager.conf << WMEOF2
  <integration>
    <name>custom-shuffle</name>
    <hook_url>SHUFFLE_WEBHOOK_URL_PLACEHOLDER</hook_url>
    <level>3</level>
    <alert_format>json</alert_format>
    <api_key>SHUFFLE_API_KEY_PLACEHOLDER</api_key>
  </integration>

  <integration>
    <name>custom-opencti</name>
    <group>sysmon_eid1_detections,sysmon_eid3_detections,sysmon_eid7_detections,sysmon_eid22_detections,syscheck_file,osquery_file,ids,sysmon_process-anomalies,audit_command,fortigate,stormshield,attack,firewall</group>
    <alert_format>json</alert_format>
    <api_key>${OPENCTI_ADMIN_TOKEN}</api_key>
    <hook_url>http://opencti:8080/graphql</hook_url>
  </integration>
</ossec_config>
WMEOF2

# Add Slack integration if webhook URL is configured
if [ -n "${SLACK_WEBHOOK_URL:-}" ]; then
    # Insert before </ossec_config>
    sed -i "/<\/ossec_config>/i\\
  <integration>\\
    <name>slack</name>\\
    <hook_url>${SLACK_WEBHOOK_URL}</hook_url>\\
    <level>10</level>\\
    <alert_format>json</alert_format>\\
  </integration>" config/wazuh_cluster/wazuh_manager.conf
    echo "  Slack notifications enabled (level 10+)."
fi

# Config files are bind-mounted :ro into containers running as various UIDs,
# so they need to be world-readable (644). Host-level access is controlled
# by the parent directory and the Docker socket group.
# Only .env (plaintext passwords, not bind-mounted) stays at 600.
# --- Generate Filebeat custom init script (runs after default init, survives down/up) ---
# The Wazuh manager regenerates filebeat.yml on every start via 1-config-filebeat.
# This script runs after it to enable archives. Bind-mounted as a cont-init.d script.
# The shard count is enforced by a high-priority index template (wazuh-shards, order 1)
# in the indexer, which overrides Filebeat's default of 3 shards.
mkdir -p config/filebeat
cat > config/filebeat/2-custom-filebeat << 'CFINITEOF'
#!/usr/bin/with-contenv bash
# Enable archive forwarding in Filebeat (runs after 1-config-filebeat)
sed -i '/archives:/{n;s/enabled: false/enabled: true/}' /etc/filebeat/filebeat.yml
CFINITEOF
chmod 755 config/filebeat/2-custom-filebeat
echo "  Filebeat init script generated (archives enabled on every start)."

chmod 644 config/wazuh_indexer/internal_users.yml \
          config/wazuh_dashboard/wazuh.yml \
          config/wazuh_cluster/wazuh_manager.conf 2>/dev/null || true
echo "  Config files generated."

# ------------------------------------------
# 5. Generate Wazuh TLS certificates
# ------------------------------------------
echo "[5/9] Generating Wazuh TLS certificates..."
if [ -f config/wazuh_indexer_ssl_certs/root-ca.pem ]; then
    echo "  Already exist, skipping."
else
    docker compose -f generate-indexer-certs.yml run --rm generator
    # Fix cert permissions immediately (generator runs as root, host user needs read access)
    docker run --rm -v "$(pwd)/config/wazuh_indexer_ssl_certs:/certs" alpine \
        sh -c "chmod 755 /certs && chmod 644 /certs/*"
    echo "  Done."
fi
# Ensure root-ca-manager.pem always exists (needed by Wazuh manager filebeat)
[ ! -f config/wazuh_indexer_ssl_certs/root-ca-manager.pem ] && \
    cp config/wazuh_indexer_ssl_certs/root-ca.pem config/wazuh_indexer_ssl_certs/root-ca-manager.pem

# ------------------------------------------
# 6. Generate Nginx self-signed TLS certificate
# ------------------------------------------
echo "[6/9] Generating Nginx TLS certificate..."
OPENCTI_HOSTNAME="${OPENCTI_HOSTNAME:-localhost}"
if [ -f config/nginx/ssl/opencti.crt ]; then
    echo "  Already exists, skipping."
else
    mkdir -p config/nginx/ssl
    openssl req -x509 -nodes -days 3650 \
        -newkey rsa:2048 \
        -keyout config/nginx/ssl/opencti.key \
        -out config/nginx/ssl/opencti.crt \
        -subj "/C=US/ST=Local/L=Local/O=OpenCTI/CN=${OPENCTI_HOSTNAME}" \
        -addext "subjectAltName=DNS:${OPENCTI_HOSTNAME},DNS:opencti,IP:127.0.0.1" \
        2>/dev/null
    echo "  Done (CN=${OPENCTI_HOSTNAME})."
fi

# ------------------------------------------
# 7. Fix permissions
# ------------------------------------------
echo "[7/9] Fixing permissions..."
# Certs must be world-readable (644/755) because containers run as different UIDs
chmod 755 config/wazuh_indexer_ssl_certs/ 2>/dev/null || true
chmod 644 config/wazuh_indexer_ssl_certs/* 2>/dev/null || true
# Integration scripts must be world-readable+executable because wazuh-integratord
# runs as UID 999 (wazuh) but bind-mounted files are owned by host UID
chmod 755 config/wazuh_integrations/custom-opencti config/wazuh_integrations/custom-opencti.py \
          config/wazuh_integrations/custom-shuffle config/wazuh_integrations/custom-shuffle.py 2>/dev/null || true
echo "  Done."

# ------------------------------------------
# 8. Start services
# ------------------------------------------
# Pull images first so the time spent fetching layers does not eat into
# the depends_on healthcheck window. On a cold cache this is the slow step,
# not the actual boot — separating it gives a much more reliable progress
# signal and avoids `compose up` returning non-zero because Elasticsearch
# was still being pulled while another service's `depends_on` waited on it.
echo "[8/9] Starting services..."
echo "  Pulling images (may take a few minutes on first install)..."
docker compose pull --quiet 2>&1 | grep -vE "^time=|level=warning" | tail -5 || true

# `--wait --wait-timeout=600` makes `compose up` block until every service is
# healthy (or fail clearly after 10 minutes), instead of relying on the
# implicit depends_on timeout (~60-120s in compose v5) that silently dropped
# step [9/9] on slower systems. 600 s is comfortably above the worst-case
# boot we have observed (Elasticsearch / OpenSearch + OpenCTI cold boot can
# legitimately need 3-4 minutes on smaller hosts).
if ! docker compose up -d --wait --wait-timeout 600; then
    echo "  ERROR: docker compose up failed or some services did not reach 'healthy' within 600s." >&2
    echo "  Re-running this script is safe (idempotent) — Docker keeps the existing containers." >&2
    docker compose ps --format "table {{.Name}}\t{{.Status}}" 2>&1 | grep -v "healthy" | head -10 >&2 || true
    exit 1
fi
echo "  Containers started and healthy."

# ------------------------------------------
# 9. Initialize Wazuh indexer security
# ------------------------------------------
echo "[9/9] Waiting for Wazuh indexer to initialize..."
INDEXER_READY=false
for i in $(seq 1 60); do
    # Wait for the indexer HTTPS port to respond (security may not be initialized yet)
    if docker compose exec -T wazuh.indexer bash -c \
        "curl -sko /dev/null https://localhost:9200/" 2>/dev/null; then
        INDEXER_READY=true
        break
    fi
    sleep 5
done

if [ "$INDEXER_READY" != "true" ]; then
    echo "  ERROR: Wazuh indexer did not become ready within 300 seconds." >&2
    echo "  Check logs: docker compose logs wazuh.indexer" >&2
    exit 1
fi

echo "  Running security admin..."
if ! docker compose exec -T wazuh.indexer bash -c '
export JAVA_HOME=/usr/share/wazuh-indexer/jdk
bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
    -cd /usr/share/wazuh-indexer/config/opensearch-security/ \
    -nhnv \
    -cacert /usr/share/wazuh-indexer/config/certs/root-ca.pem \
    -cert /usr/share/wazuh-indexer/config/certs/admin.pem \
    -key /usr/share/wazuh-indexer/config/certs/admin-key.pem \
    -icl -h wazuh.indexer
' 2>&1 | tail -5; then
    echo "  WARNING: Security admin returned non-zero (may already be initialized)." >&2
fi

# Verify indexer is accessible with the configured password
echo "  Verifying indexer security..."
if ! docker compose exec -T wazuh.indexer bash -c \
    "curl -sku admin:${WAZUH_INDEXER_PASSWORD} https://localhost:9200/_cluster/health" 2>/dev/null | grep -q '"status"'; then
    echo "  ERROR: Cannot authenticate to indexer with configured password." >&2
    echo "  Check logs: docker compose logs wazuh.indexer" >&2
    exit 1
fi

# Set index template with high priority (order 1) to override Filebeat's template (order 0)
# This persists in the indexer data volume and survives docker compose down/up
echo "  Configuring index template (1 shard per index)..."
docker compose exec -T wazuh.indexer bash -c "
curl -sku admin:${WAZUH_INDEXER_PASSWORD} -X PUT 'https://localhost:9200/_template/wazuh-shards' \
  -H 'Content-Type: application/json' -d '{
  \"order\": 1,
  \"index_patterns\": [\"wazuh-alerts-*\", \"wazuh-archives-*\"],
  \"settings\": {
    \"index.number_of_shards\": 1,
    \"index.number_of_replicas\": 0
  }
}' 2>/dev/null | grep -q 'acknowledged' && echo '  Index template: 1 shard, 0 replicas (priority 1).' || echo '  WARNING: Could not create index template.' >&2
"
docker compose exec -T wazuh.indexer bash -c "
curl -sku admin:${WAZUH_INDEXER_PASSWORD} -X PUT 'https://localhost:9200/_template/wazuh-monitoring-shards' \
  -H 'Content-Type: application/json' -d '{
  \"order\": 1,
  \"index_patterns\": [\"wazuh-monitoring-*\", \"wazuh-statistics-*\"],
  \"settings\": {
    \"index.number_of_shards\": 1,
    \"index.number_of_replicas\": 0
  }
}' 2>/dev/null | grep -q 'acknowledged' || echo '  WARNING: Could not create monitoring index template.' >&2
"

# Filebeat starts pushing as soon as wazuh.manager is up (step 8) — earlier
# than the wazuh-shards template can be applied here. So today's
# wazuh-{alerts,archives}-4.x-* indices may already exist with the legacy
# 3-shard template's settings. Reset them so Filebeat recreates them with
# the 1-shard template. Guarded by a low doc-count threshold to avoid
# nuking real data on subsequent setup.sh re-runs.
docker compose exec -T -e PW="${WAZUH_INDEXER_PASSWORD}" wazuh.indexer python3 - <<'PYEOF' || true
import os, json, ssl, base64, urllib.request
auth = base64.b64encode(b'admin:' + os.environ['PW'].encode()).decode()
ctx = ssl._create_unverified_context()
def api(path, method='GET'):
    req = urllib.request.Request('https://localhost:9200' + path, method=method)
    req.add_header('Authorization', 'Basic ' + auth)
    return urllib.request.urlopen(req, context=ctx, timeout=10).read()
try:
    raw = api('/_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*?format=json')
    indices = json.loads(raw)
except Exception as e:
    print('  Skipping shard-fix probe (%s)' % e)
    raise SystemExit
reset = 0
for idx in indices:
    pri = int(idx.get('pri') or 1)
    docs = int((idx.get('docs.count') or '0') or 0)
    if pri != 1 and docs < 10000:
        api('/' + idx['index'], method='DELETE')
        reset += 1
if reset:
    print('  Reset %d fresh index(es) so the 1-shard template applies.' % reset)
PYEOF

# Apply index lifecycle policies (hot → warm → delete)
echo "  Applying index lifecycle policies..."

# Helper: create ISM policy only if it doesn't already exist
apply_ism_policy() {
  local POLICY_NAME="$1" POLICY_JSON="$2" LABEL="$3"
  docker compose exec -T wazuh.indexer bash -c "
    STATUS=\$(curl -sku admin:${WAZUH_INDEXER_PASSWORD} -o /dev/null -w '%{http_code}' \
      'https://localhost:9200/_plugins/_ism/policies/${POLICY_NAME}' 2>/dev/null)
    if [ \"\$STATUS\" = '200' ]; then
      echo '  ${LABEL} (already exists).'
    else
      curl -sku admin:${WAZUH_INDEXER_PASSWORD} -X PUT \
        'https://localhost:9200/_plugins/_ism/policies/${POLICY_NAME}' \
        -H 'Content-Type: application/json' -d '${POLICY_JSON}' 2>/dev/null \
        | grep -q 'policy_id' && echo '  ${LABEL}.' \
        || echo '  WARNING: Could not apply ${POLICY_NAME} policy.' >&2
    fi
  "
}

# Alerts: hot 90d → warm → delete at 1 year
apply_ism_policy "wazuh-alerts-lifecycle" \
  "{\"policy\":{\"description\":\"Wazuh alerts: hot 90d, warm, delete at 1 year\",\"default_state\":\"hot\",\"states\":[{\"name\":\"hot\",\"transitions\":[{\"state_name\":\"warm\",\"conditions\":{\"min_index_age\":\"90d\"}}]},{\"name\":\"warm\",\"actions\":[{\"read_only\":{}}],\"transitions\":[{\"state_name\":\"delete\",\"conditions\":{\"min_index_age\":\"365d\"}}]},{\"name\":\"delete\",\"actions\":[{\"delete\":{}}]}],\"ism_template\":[{\"index_patterns\":[\"wazuh-alerts-*\"],\"priority\":100}]}}" \
  "Alerts lifecycle: hot 90d → warm → delete 1y"

# Archives: hot 90d → warm → delete at 1 year
apply_ism_policy "wazuh-archives-lifecycle" \
  "{\"policy\":{\"description\":\"Wazuh archives: hot 90d, warm, delete at 1 year\",\"default_state\":\"hot\",\"states\":[{\"name\":\"hot\",\"transitions\":[{\"state_name\":\"warm\",\"conditions\":{\"min_index_age\":\"90d\"}}]},{\"name\":\"warm\",\"actions\":[{\"read_only\":{}}],\"transitions\":[{\"state_name\":\"delete\",\"conditions\":{\"min_index_age\":\"365d\"}}]},{\"name\":\"delete\",\"actions\":[{\"delete\":{}}]}],\"ism_template\":[{\"index_patterns\":[\"wazuh-archives-*\"],\"priority\":100}]}}" \
  "Archives lifecycle: hot 90d → warm → delete 1y"

# Monitoring/Statistics: delete after 30 days (no warm, low-value data)
apply_ism_policy "wazuh-monitoring-lifecycle" \
  "{\"policy\":{\"description\":\"Wazuh monitoring/statistics: delete after 30 days\",\"default_state\":\"hot\",\"states\":[{\"name\":\"hot\",\"transitions\":[{\"state_name\":\"delete\",\"conditions\":{\"min_index_age\":\"30d\"}}]},{\"name\":\"delete\",\"actions\":[{\"delete\":{}}]}],\"ism_template\":[{\"index_patterns\":[\"wazuh-monitoring-*\"],\"priority\":100},{\"index_patterns\":[\"wazuh-statistics-*\"],\"priority\":100}]}}" \
  "Monitoring lifecycle: delete after 30d"

# Create wazuh-archives index pattern so archives are browsable in Dashboard > Discover
echo "  Creating wazuh-archives index pattern..."
docker compose exec -T wazuh.indexer bash -c "
curl -sku admin:${WAZUH_INDEXER_PASSWORD} -XPOST 'https://localhost:9200/.kibana/_doc/index-pattern:wazuh-archives-*' \
  -H 'Content-Type: application/json' -d '{
  \"type\": \"index-pattern\",
  \"index-pattern\": {
    \"title\": \"wazuh-archives-*\",
    \"timeFieldName\": \"timestamp\"
  }
}' 2>/dev/null | grep -q '\"result\"' && echo '  Index pattern wazuh-archives-* created.' || echo '  WARNING: Could not create archives index pattern.' >&2
"

# Create Shuffle workflow with OpenCTI enrichment and wire Wazuh integration
echo "  Creating Shuffle workflow..."
SHUFFLE_WF_ID=$(curl -sk -X POST https://localhost:3443/api/v1/workflows \
  -H "Authorization: Bearer ${SHUFFLE_DEFAULT_APIKEY}" \
  -H "Content-Type: application/json" \
  -d '{"name":"Wazuh Alert Triage","description":"Receives Wazuh alerts, enriches high-severity with OpenCTI threat intel"}' 2>/dev/null \
  | python3 -c "import sys,json; print(json.load(sys.stdin).get('id',''))" 2>/dev/null || true)

if [ -n "$SHUFFLE_WF_ID" ]; then
    SHUFFLE_EXEC_URL="http://shuffle-backend:5001/api/v1/workflows/${SHUFFLE_WF_ID}/execute"
    echo "  Workflow created: ${SHUFFLE_WF_ID}"

    # Update workflow with triage actions: parse alert → check severity → enrich with OpenCTI
    curl -sk -X PUT "https://localhost:3443/api/v1/workflows/${SHUFFLE_WF_ID}" \
      -H "Authorization: Bearer ${SHUFFLE_DEFAULT_APIKEY}" \
      -H "Content-Type: application/json" \
      -d "$(python3 -c "
import json, uuid
parse_id = str(uuid.uuid4())
enrich_id = str(uuid.uuid4())
log_id = str(uuid.uuid4())
wf = {
    'name': 'Wazuh Alert Triage',
    'description': 'Receives Wazuh alerts, enriches high-severity with OpenCTI threat intel',
    'actions': [
        {
            'id': parse_id,
            'app_name': 'Shuffle Tools',
            'app_version': '1.2.0',
            'name': 'repeat_back_to_me',
            'label': 'Parse Alert',
            'is_valid': True,
            'isStartNode': True,
            'environment': 'Shuffle',
            'position': {'x': 200, 'y': 100},
            'parameters': [{'name': 'call', 'value': '\$exec'}]
        },
        {
            'id': enrich_id,
            'app_name': 'HTTP',
            'app_version': '1.4.0',
            'name': 'curl',
            'label': 'Enrich with OpenCTI',
            'is_valid': True,
            'environment': 'Shuffle',
            'position': {'x': 550, 'y': 100},
            'parameters': [
                {'name': 'url', 'value': 'http://opencti:8080/graphql'},
                {'name': 'method', 'value': 'POST'},
                {'name': 'headers', 'value': 'Content-Type: application/json\nAuthorization: Bearer ${OPENCTI_ADMIN_TOKEN}'},
                {'name': 'body', 'value': json.dumps({'query': '{ indicators(first:5, orderBy: created_at, orderMode: desc) { edges { node { name pattern x_opencti_score } } } }'})},
            ]
        },
        {
            'id': log_id,
            'app_name': 'Shuffle Tools',
            'app_version': '1.2.0',
            'name': 'repeat_back_to_me',
            'label': 'Log Enrichment Result',
            'is_valid': True,
            'environment': 'Shuffle',
            'position': {'x': 900, 'y': 100},
            'parameters': [{'name': 'call', 'value': '\$enrich_with_opencti'}]
        }
    ],
    'branches': [
        {'id': str(uuid.uuid4()), 'source_id': parse_id, 'destination_id': enrich_id, 'conditions': []},
        {'id': str(uuid.uuid4()), 'source_id': enrich_id, 'destination_id': log_id, 'conditions': []}
    ],
    'triggers': []
}
print(json.dumps(wf))
")" 2>/dev/null | python3 -c "import sys,json; r=json.load(sys.stdin); print('  Workflow updated with triage actions.' if r.get('id') else '  WARNING: Could not update workflow.')" 2>/dev/null

    echo "  Configuring Wazuh → Shuffle integration..."
    # Substitute real values into the placeholders in the host template
    # (config/wazuh_cluster/wazuh_manager.conf). The integration uses the
    # custom-shuffle script (config/wazuh_integrations/custom-shuffle{,.py}),
    # which sends the alert with an "Authorization: Bearer <api_key>" header
    # — the vendor `shuffle` integration does not, so direct calls to
    # /api/v1/workflows/<id>/execute would fail with HTTP 403.
    #
    # Patching only the host template is sufficient and authoritative: the
    # manager image's cont-init mount_files copies it into
    # /var/ossec/etc/ossec.conf on every container start, and the unconditional
    # `docker compose restart wazuh.manager` below re-runs that copy. A separate
    # in-container sed would just be overwritten by that restart, so it is omitted.
    sed -i "s|SHUFFLE_WEBHOOK_URL_PLACEHOLDER|${SHUFFLE_EXEC_URL}|" config/wazuh_cluster/wazuh_manager.conf
    sed -i "s|SHUFFLE_API_KEY_PLACEHOLDER|${SHUFFLE_DEFAULT_APIKEY}|" config/wazuh_cluster/wazuh_manager.conf
    echo "  Wazuh → Shuffle integration configured."
else
    echo "  WARNING: Could not create Shuffle workflow. Configure manually." >&2
    echo "  See: bash scripts/configure-shuffle.sh" >&2
fi

# Restart manager and dashboard to pick up new indexer credentials + Filebeat config
# Also restart nginx to refresh upstream DNS cache (IPs may change after container recreation)
docker compose restart wazuh.manager wazuh.dashboard nginx 2>&1 | tail -3

# Import pre-configured dashboards into Wazuh Dashboard
if [ -f config/wazuh_dashboard/saved_objects.ndjson ]; then
    echo "  Importing Wazuh Dashboard saved objects..."
    for i in $(seq 1 30); do
        IMPORT_RESULT=$(curl -sk -o /dev/null -w '%{http_code}' \
            -u "admin:${WAZUH_INDEXER_PASSWORD}" \
            "https://localhost:9443/api/saved_objects/_import?overwrite=true" \
            -H "osd-xsrf: true" \
            --form "file=@config/wazuh_dashboard/saved_objects.ndjson;type=application/x-ndjson" 2>/dev/null) || true
        if [ "$IMPORT_RESULT" = "200" ]; then
            echo "  SOC Security Overview dashboard imported."
            break
        fi
        sleep 10
    done
    if [ "$IMPORT_RESULT" != "200" ]; then
        echo "  WARNING: Could not import dashboard saved objects (HTTP $IMPORT_RESULT)." >&2
    fi
fi

echo
echo "============================================"
echo "  Deployment complete!"
echo "============================================"
echo
echo "  Wazuh Dashboard:  https://localhost:9443"
echo "    Username: admin"
echo "    Password: ${WAZUH_INDEXER_PASSWORD}"
echo
echo "  OpenCTI Platform: https://localhost:8443"
echo "    Email:    ${OPENCTI_ADMIN_EMAIL}"
echo "    Password: ${OPENCTI_ADMIN_PASSWORD}"
echo
echo "  Wazuh Agent Ports: 1514/tcp 1515/tcp 514/udp 55000/tcp"
echo
echo "  Threat intel connectors active:"
echo "    MITRE ATT&CK, URLhaus, CISA KEV, ThreatFox, OpenCTI Datasets"
echo
echo "  Optional connectors (need API keys in .env):"
echo "    docker compose --profile alienvault up -d"
echo "    docker compose --profile abuseipdb up -d"
echo "    docker compose --profile cve up -d"
echo
echo "  Shuffle SOAR:     https://localhost:${SHUFFLE_PORT:-3443}"
echo "    Username: ${SHUFFLE_DEFAULT_USERNAME:-admin}"
echo "    Password: ${SHUFFLE_DEFAULT_PASSWORD}"
echo "    Wazuh → Shuffle: auto-configured (level 3+ alerts)"
echo
echo "  Self-signed certs — browser warnings expected."
echo "  Set OPENCTI_HOSTNAME in .env for custom CN."
echo
echo "  Web proxy: cp proxy.env.example proxy.env"
echo "    Then edit proxy.env and restart services."
echo "============================================"
