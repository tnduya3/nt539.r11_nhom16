import subprocess
from typing import Dict, List
from scapy.all import Ether, IP, TCP, UDP, ICMP, raw
from src.tools.syntax_checker import check_syntax, build_restore_payload

PNUM = {"icmp": 1, "tcp": 6, "udp": 17}
SNIFFER = (
    "import socket,sys,time;"
    "s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800));"
    "s.bind(('veth-s',0));s.settimeout(0.35);print('OK',flush=True);"
    "src,dst,pn,dp=sys.argv[1],sys.argv[2],int(sys.argv[3]),int(sys.argv[4]);"
    "end=time.time()+0.35\n"
    "while time.time()<end:\n"
    " try: f=s.recv(2048)\n"
    " except socket.timeout: break\n"
    " if len(f)<34 or f[23]!=pn: continue\n"
    " if socket.inet_ntoa(f[26:30])!=src or socket.inet_ntoa(f[30:34])!=dst: continue\n"
    " if pn in (6,17):\n"
    "  i=14+(f[14]&15)*4\n"
    "  if len(f)<i+4 or int.from_bytes(f[i+2:i+4],'big')!=dp: continue\n"
    " sys.exit(0)\n"
    "sys.exit(1)\n"
)


def check_netns_health() -> Dict:
    """Verify the 3-namespace sandbox exists and ip_forward is enabled on ns_fw."""
    proc = subprocess.run(["ip", "netns", "list"], text=True, capture_output=True)
    if proc.returncode != 0:
        return {"ok": False, "error": f"ip netns list failed: {(proc.stderr or proc.stdout).strip()}"}
    present = {line.split()[0] for line in proc.stdout.splitlines() if line.strip()}
    missing = [ns for ns in ("ns_client", "ns_fw", "ns_server") if ns not in present]
    if missing:
        return {"ok": False, "error": f"Missing network namespaces: {missing}. Run setup_netns.sh up."}
    fwd = subprocess.run(
        ["ip", "netns", "exec", "ns_fw", "sysctl", "-n", "net.ipv4.ip_forward"],
        text=True, capture_output=True,
    )
    if fwd.returncode != 0 or fwd.stdout.strip() != "1":
        return {"ok": False, "error": f"ns_fw ip_forward is not enabled (got: {fwd.stdout.strip()!r})"}
    return {"ok": True, "error": ""}


def _pkt_hex(tc: Dict) -> str:
    eth = Ether(src="02:00:00:00:01:02", dst="02:00:00:00:01:01")
    ip = IP(src=tc["src_ip"], dst=tc["dst_ip"])
    p = tc["proto"].lower()
    l4 = TCP(sport=44444, dport=int(tc["dport"]), flags="S") if p == "tcp" else (
         UDP(sport=44444, dport=int(tc["dport"])) if p == "udp" else ICMP(type=8, code=0))
    return raw(eth / ip / l4).hex()


def _send(pkt_hex: str) -> None:
    subprocess.run(
        ["ip", "netns", "exec", "ns_client", "python3", "-c",
         "import socket,sys; s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW); s.bind(('veth-c',0)); s.send(bytes.fromhex(sys.argv[1])); s.close()",
         pkt_hex],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )


def verify_policy(rules: List[str], default_policy: str, packet_tests: List[Dict], check_health: bool = True) -> Dict:
    syn = check_syntax(rules, default_policy=default_policy)
    if not syn["valid"]:
        return {"syntax_valid": False, "error": syn["error"], "passed": 0, "total": len(packet_tests), "details": []}
    if check_health:
        health = check_netns_health()
        if not health["ok"]:
            return {"syntax_valid": True, "error": health["error"], "passed": 0, "total": len(packet_tests), "details": []}
    res = subprocess.run(
        ["ip", "netns", "exec", "ns_fw", "iptables-restore"],
        input=build_restore_payload(syn["normalized_rules"], default_policy),
        text=True, capture_output=True,
    )
    if res.returncode != 0:
        return {"syntax_valid": False, "error": (res.stderr or res.stdout).strip(), "passed": 0, "total": len(packet_tests), "details": []}

    details, passed = [], 0
    for tc in packet_tests:
        p = tc["proto"].lower()
        if p not in PNUM:
            details.append({**tc, "actual": "ERROR", "ok": False, "error": f"Unsupported protocol: {p}"})
            continue
        dp = int(tc["dport"]) if tc.get("dport") is not None else 0
        sn = subprocess.Popen(
            ["ip", "netns", "exec", "ns_server", "python3", "-c", SNIFFER,
             tc["src_ip"], tc["dst_ip"], str(PNUM[p]), str(dp)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        ready = sn.stdout.readline().strip() if sn.stdout else ""
        if ready != "OK":
            err = sn.stderr.read().strip() if sn.stderr else ""
            sn.kill()
            return {
                "syntax_valid": True,
                "error": f"Sniffer failed to start: {err or 'no OK signal'}",
                "passed": passed, "total": len(packet_tests), "details": details,
            }
        _send(_pkt_hex(tc))
        try:
            rc = sn.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            sn.kill()
            return {
                "syntax_valid": True,
                "error": "Sniffer timed out unexpectedly (process hung)",
                "passed": passed, "total": len(packet_tests), "details": details,
            }
        if rc not in (0, 1):
            err = sn.stderr.read().strip() if sn.stderr else ""
            return {
                "syntax_valid": True,
                "error": f"Sniffer exited with code {rc}: {err}",
                "passed": passed, "total": len(packet_tests), "details": details,
            }
        actual = "ALLOW" if rc == 0 else "DENY"
        ok = actual == tc["expected"]
        passed += int(ok)
        details.append({**tc, "actual": actual, "ok": ok})
    return {"syntax_valid": True, "error": "", "passed": passed, "total": len(packet_tests), "details": details}
