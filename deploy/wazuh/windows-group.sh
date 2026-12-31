#!/usr/bin/env bash
# The Wazuh group "windows-poc" holds the monitoring settings of the Windows laptop (deploy/windows-endpoint/agent.conf).
# A laptop can only enroll into a group that exists, so load it before the first laptop is added.
#
#   windows-group.sh load     create the group if needed, check the settings and activate them
#   windows-group.sh reload   the same, but only if the server already has the group
#
# Run it on the computer with the Wazuh server. AEGIS_WAZUH_STACK is the folder with Wazuh's docker-compose.yml.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STACK="${AEGIS_WAZUH_STACK:?set it to the folder with the docker-compose.yml of Wazuh}"
SETTINGS="$ROOT/deploy/windows-endpoint/agent.conf"
GROUP=windows-poc
DIR="/var/ossec/etc/shared/$GROUP"
MANAGER=(docker compose -f "$STACK/docker-compose.yml" exec -T wazuh.manager)

has_group() { "${MANAGER[@]}" test -d "$DIR" </dev/null; }

load() {
  has_group || "${MANAGER[@]}" /var/ossec/bin/agent_groups -q -a -g "$GROUP" </dev/null
  # Laptops never receive a file whose name starts with a dot, so a mistake is caught before it reaches them.
  "${MANAGER[@]}" sh -c "umask 007; cat > $DIR/.agent.conf.tmp && chown wazuh:wazuh $DIR/.agent.conf.tmp" < "$SETTINGS"
  if ! "${MANAGER[@]}" /var/ossec/bin/verify-agent-conf -f "$DIR/.agent.conf.tmp" </dev/null; then
    "${MANAGER[@]}" rm -f "$DIR/.agent.conf.tmp" </dev/null
    echo "Wazuh rejected the laptop's monitoring settings; the old ones stay active."
    return 1
  fi
  "${MANAGER[@]}" mv "$DIR/.agent.conf.tmp" "$DIR/agent.conf" </dev/null
  echo "Laptop monitoring settings: loaded into the group $GROUP."
}

case "${1:-}" in
  load) load ;;
  reload) if has_group; then load; fi ;;
  *) sed -n '2,9p' "$0"; exit 1 ;;
esac
