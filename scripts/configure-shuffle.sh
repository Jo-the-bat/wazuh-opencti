#!/usr/bin/env bash
# Configure Wazuh to send alerts to a Shuffle webhook.
# Usage: bash scripts/configure-shuffle.sh <webhook-url>
#
# Steps before running this script:
#   1. Open Shuffle UI at https://localhost:3443
#   2. Create a workflow with a Webhook trigger
#   3. Click the trigger, copy the Webhook URL
#   4. Run this script with that URL
set -euo pipefail

WEBHOOK_URL="${1:-}"

if [ -z "$WEBHOOK_URL" ]; then
    echo "Usage: $0 <shuffle-webhook-url>"
    echo ""
    echo "Get the webhook URL from the Shuffle UI:"
    echo "  1. Login at https://localhost:3443"
    echo "  2. Create a workflow with a Webhook trigger"
    echo "  3. Click the trigger node, copy the URL"
    echo "  4. Convert external URL to internal: replace"
    echo "     'https://localhost:3443' with 'http://shuffle-backend:5001'"
    exit 1
fi

# Convert external URL to internal Docker network URL if needed
WEBHOOK_URL=$(echo "$WEBHOOK_URL" | sed 's|https://localhost:[0-9]*/|http://shuffle-backend:5001/|')
echo "Webhook URL: $WEBHOOK_URL"

# setup.sh already wires the custom-shuffle integration automatically. This
# script is the manual override: it re-points the existing <name>custom-shuffle</name>
# block's hook_url to a different Shuffle workflow/webhook. We patch BOTH the
# host template (config/wazuh_cluster/wazuh_manager.conf — the source of truth
# the manager re-copies into ossec.conf on every start) AND the running
# in-container config, then restart. Patching only the container would be
# reverted by the restart.
echo "Configuring Wazuh manager..."

HOST_CONF="config/wazuh_cluster/wazuh_manager.conf"
if [ -f "$HOST_CONF" ]; then
    sed -i "s|<hook_url>http://shuffle-backend[^<]*</hook_url>|<hook_url>${WEBHOOK_URL}</hook_url>|" "$HOST_CONF"
else
    echo "  WARNING: $HOST_CONF not found — patching the running container only." >&2
fi

docker compose exec -T wazuh.manager bash -c "
sed -i 's|<hook_url>http://shuffle-backend[^<]*</hook_url>|<hook_url>${WEBHOOK_URL}</hook_url>|' /var/ossec/etc/ossec.conf
"

# Verify
echo ""
echo "Integration config:"
docker compose exec -T wazuh.manager grep -A 5 "custom-shuffle" /var/ossec/etc/ossec.conf | head -6

# Restart manager
echo ""
echo "Restarting Wazuh manager..."
docker compose restart wazuh.manager 2>&1 | tail -1

echo ""
echo "Done. Wazuh will now send level 3+ alerts to Shuffle."
echo "Check integration logs: docker compose exec wazuh.manager tail -f /var/ossec/logs/integrations.log"
