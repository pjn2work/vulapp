#!/bin/bash
# Stops Docker containers on this host from opening connections into the LAN.
#
# Containers can still:
#   - answer connections made to them (people using VulApp, from the LAN or the internet)
#   - reach the internet (Probely, package mirrors, ...)
#   - talk to other containers, under Docker's own rules
#   - send DNS queries to the default gateway (the router)
# Containers can no longer:
#   - open connections to any private address: your LAN, the router's admin page,
#     Tailscale (100.64.0.0/10), link-local (169.254.0.0/16)
#   - open SSH connections to this Pi itself
# Connections into the Pi from the LAN (your SSH from the work laptop) are not touched.
#
# Install on the Pi (as root):
#   install -m 0755 vulapp-firewall.sh /usr/local/sbin/vulapp-firewall.sh
#   install -m 0644 vulapp-firewall.service /etc/systemd/system/vulapp-firewall.service
#   systemctl daemon-reload
#   systemctl enable --now vulapp-firewall.service
#
# Usage: vulapp-firewall.sh [apply|remove|status]
# Settings (environment variables):
#   GATEWAY   router address containers may send DNS to (default: the default route's gateway)
#   SSH_PORT  this Pi's SSH port (default: 22)
#
# IPv4 only. Docker gives containers no IPv6 unless you enable it; if you do, add the
# same rules with ip6tables.

set -euo pipefail

FWD_CHAIN=VULAPP-ISOLATE        # container -> other hosts (jumped to from DOCKER-USER)
HOST_CHAIN=VULAPP-ISOLATE-HOST  # container -> this Pi (jumped to from INPUT)
SSH_PORT="${SSH_PORT:-22}"
GATEWAY="${GATEWAY:-$(ip -4 route show default | awk '{print $3; exit}')}"
PRIVATE_NETS=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10)
# Docker bridges: docker0 (default network) and br-<id> (compose / user-defined networks).
DOCKER_IFACES=(docker0 br-+)

if [[ $EUID -ne 0 ]]; then
    echo "Run as root." >&2
    exit 1
fi

remove_jumps() {
    local iface
    for iface in "${DOCKER_IFACES[@]}"; do
        while iptables -D DOCKER-USER -i "$iface" -j "$FWD_CHAIN" 2>/dev/null; do :; done
        while iptables -D INPUT -i "$iface" -j "$HOST_CHAIN" 2>/dev/null; do :; done
    done
}

apply() {
    if ! iptables -n -L DOCKER-USER >/dev/null 2>&1; then
        echo "Chain DOCKER-USER not found. Start Docker first (systemctl start docker)." >&2
        exit 1
    fi

    # Build the chains from scratch, so running apply twice gives the same rules.
    iptables -N "$FWD_CHAIN" 2>/dev/null || iptables -F "$FWD_CHAIN"
    iptables -A "$FWD_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    local iface net
    for iface in "${DOCKER_IFACES[@]}"; do
        iptables -A "$FWD_CHAIN" -o "$iface" -j RETURN
    done
    if [[ -n "$GATEWAY" ]]; then
        iptables -A "$FWD_CHAIN" -d "$GATEWAY" -p udp --dport 53 -j RETURN
        iptables -A "$FWD_CHAIN" -d "$GATEWAY" -p tcp --dport 53 -j RETURN
    fi
    for net in "${PRIVATE_NETS[@]}"; do
        iptables -A "$FWD_CHAIN" -d "$net" -j DROP
    done

    iptables -N "$HOST_CHAIN" 2>/dev/null || iptables -F "$HOST_CHAIN"
    iptables -A "$HOST_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables -A "$HOST_CHAIN" -p tcp --dport "$SSH_PORT" -j DROP

    remove_jumps
    for iface in "${DOCKER_IFACES[@]}"; do
        iptables -I DOCKER-USER 1 -i "$iface" -j "$FWD_CHAIN"
        iptables -I INPUT 1 -i "$iface" -j "$HOST_CHAIN"
    done
    echo "Applied. Containers can no longer open connections to: ${PRIVATE_NETS[*]} (DNS to ${GATEWAY:-none} allowed), or to this Pi on port $SSH_PORT."
}

remove() {
    remove_jumps
    local chain
    for chain in "$FWD_CHAIN" "$HOST_CHAIN"; do
        iptables -F "$chain" 2>/dev/null || true
        iptables -X "$chain" 2>/dev/null || true
    done
    echo "Removed."
}

status() {
    iptables -n -v -L DOCKER-USER
    echo
    iptables -n -v -L "$FWD_CHAIN" 2>/dev/null || echo "$FWD_CHAIN: not present"
    echo
    iptables -n -v -L "$HOST_CHAIN" 2>/dev/null || echo "$HOST_CHAIN: not present"
}

case "${1:-apply}" in
    apply) apply ;;
    remove) remove ;;
    status) status ;;
    *) echo "Usage: $0 [apply|remove|status]" >&2; exit 2 ;;
esac
