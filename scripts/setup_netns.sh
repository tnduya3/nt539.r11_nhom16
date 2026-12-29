#!/usr/bin/env bash
set -e
cleanup() {
  ip netns del ns_client 2>/dev/null || true
  ip netns del ns_fw 2>/dev/null || true
  ip netns del ns_server 2>/dev/null || true
}
[[ "${1:-up}" == "down" ]] && { cleanup; echo "[OK] Da xoa 3 namespace."; exit 0; }
cleanup
ip netns add ns_client; ip netns add ns_fw; ip netns add ns_server
ip link add veth-c type veth peer name veth-fw-c
ip link add veth-fw-s type veth peer name veth-s
ip link set veth-c netns ns_client; ip link set veth-fw-c netns ns_fw
ip link set veth-fw-s netns ns_fw; ip link set veth-s netns ns_server
ip netns exec ns_client ip link set dev veth-c address 02:00:00:00:01:02
ip netns exec ns_fw ip link set dev veth-fw-c address 02:00:00:00:01:01
ip netns exec ns_fw ip link set dev veth-fw-s address 02:00:00:00:02:01
ip netns exec ns_server ip link set dev veth-s address 02:00:00:00:02:02
ip netns exec ns_client ip addr add 172.31.1.2/24 dev veth-c
ip netns exec ns_fw ip addr add 172.31.1.1/24 dev veth-fw-c
ip netns exec ns_fw ip addr add 172.31.2.1/24 dev veth-fw-s
ip netns exec ns_server ip addr add 172.31.2.2/24 dev veth-s
for ns in ns_client ns_fw ns_server; do ip netns exec "$ns" ip link set lo up; done
ip netns exec ns_client ip link set veth-c up
ip netns exec ns_fw ip link set veth-fw-c up
ip netns exec ns_fw ip link set veth-fw-s up
ip netns exec ns_server ip link set veth-s up
ip netns exec ns_fw sysctl -qw net.ipv4.ip_forward=1
for k in all default veth-fw-c veth-fw-s; do ip netns exec ns_fw sysctl -qw net.ipv4.conf.$k.rp_filter=0; done
ip netns exec ns_client ip route add default via 172.31.1.1 dev veth-c
ip netns exec ns_fw ip route add default via 172.31.2.2 dev veth-fw-s
ip netns exec ns_server ip route add default via 172.31.2.1 dev veth-s
ip netns exec ns_client ip neigh replace 172.31.1.1 lladdr 02:00:00:00:01:01 dev veth-c nud permanent
ip netns exec ns_fw ip neigh replace 172.31.2.2 lladdr 02:00:00:00:02:02 dev veth-fw-s nud permanent
ip netns exec ns_client ping -c 1 -W 1 172.31.2.2 >/dev/null
echo "[OK 1/5] Sandbox 3 namespace da san sang."
