#!/usr/bin/env python3
"""
Heartbeat Protector — Complete Loader using pyroute2
Run: sudo python3 loader.py
     sudo python3 loader.py unload

Install: pip install pyroute2
"""
import os, sys, subprocess
from pyroute2 import IPRoute

# ── Hardcoded config ────────────────────────────────────────────────────────
IFACE    = "eth0"
BPF_OBJ  = "heartbeat_protector.o"
MAP_PATH = "/sys/fs/bpf/priority_ports"

PRIORITY_PORTS = {
    179:  7,   # BGP Keepalive
    2380: 7,   # etcd Raft heartbeat
    8300: 7,   # Consul RPC
    2379: 6,   # etcd client
    6443: 5,   # Kubernetes API
    2181: 6,   # ZooKeeper
}

# ── Helpers ─────────────────────────────────────────────────────────────────
def port_to_bytes(port):
    low  = port & 0xff
    high = (port >> 8) & 0xff
    return f"{low} {high}"

def prio_to_bytes(prio):
    return f"{prio} 0 0 0"

def bpftool(cmd):
    return subprocess.run(f"bpftool {cmd}", shell=True,
                          capture_output=True, text=True)

def mount_bpffs():
    subprocess.run(
        "mount -t bpf bpf /sys/fs/bpf",
        shell=True, capture_output=True
    )

def load_map_entries():
    print(f"[6] Loading {len(PRIORITY_PORTS)} priority ports into map...")
    for port, prio in PRIORITY_PORTS.items():
        key = port_to_bytes(port)
        val = prio_to_bytes(prio)
        r   = bpftool(f"map update pinned {MAP_PATH} key {key} value {val}")
        status = "OK  " if r.returncode == 0 else "FAIL"
        print(f"    [{status}] port {port:5d} → priority {prio}")

# ── Load ─────────────────────────────────────────────────────────────────────
def load():
    if os.geteuid() != 0:
        sys.exit("[ERROR] Must run as root")

    if not os.path.exists(BPF_OBJ):
        sys.exit(f"[ERROR] {BPF_OBJ} not found — run make first")

    # 1. mount bpf filesystem
    print("[1] Mounting BPF filesystem...")
    mount_bpffs()

    with IPRoute() as ip:

        # 2. get interface index
        idx = ip.link_lookup(ifname=IFACE)[0]
        print(f"[2] Interface {IFACE} index = {idx}")

        # 3. clean up existing qdiscs
        print(f"[3] Cleaning up existing qdiscs on {IFACE}...")
        try:
            ip.tc("del", "prio", idx, handle="1:")
        except Exception:
            pass
        try:
            ip.tc("del", "clsact", idx)
        except Exception:
            pass

        # 4. add prio qdisc as root
        # this is what actually reorders packets by skb->priority
        # band 1 → priority 6,7  dequeued first always
        # band 2 → priority 4,5
        # band 3 → priority 0-3  dequeued last
        print(f"[4] Adding prio qdisc (root) on {IFACE}...")
        ip.tc(
            "add",
            "prio",
            idx,
            handle="1:",
            parent="root",
            bands=3,
        )
        print(f"    [OK] prio qdisc added")

        # 5. add clsact qdisc
        # provides ingress and egress hook points for BPF programs
        print(f"[5] Adding clsact qdisc on {IFACE}...")
        ip.tc(
            "add",
            "clsact",
            idx,
        )
        print(f"    [OK] clsact qdisc added")

        # 6. attach BPF program to egress hook
        # stamps skb->priority on every outgoing packet
        # prio qdisc then acts on that value
        print(f"[6] Attaching BPF program to {IFACE} egress...")
        ip.tc(
            "add-filter",
            "bpf",
            idx,
            ":1",
            parent="ffff:fff3",    # egress hook
            classid=1,
            direct_action=True,
            kind="bpf",
            bpf_obj=BPF_OBJ,
            bpf_section="tc",
        )
        print(f"    [OK] BPF program attached to egress")

    # 7. load map entries
    load_map_entries()

    print(f"\n[READY] Heartbeat Protector active on {IFACE}")
    print(f"        clsact  → runs BPF program  → stamps skb->priority")
    print(f"        prio    → reads priority    → transmits band 1 first")

# ── Unload ───────────────────────────────────────────────────────────────────
def unload():
    if os.geteuid() != 0:
        sys.exit("[ERROR] Must run as root")

    with IPRoute() as ip:
        idx = ip.link_lookup(ifname=IFACE)[0]

        print(f"[1] Removing BPF filter from {IFACE} egress...")
        try:
            ip.tc("del-filter", "bpf", idx, parent="ffff:fff3")
            print("    [OK]")
        except Exception:
            print("    [INFO] Filter not found, already clean")

        print(f"[2] Removing clsact qdisc from {IFACE}...")
        try:
            ip.tc("del", "clsact", idx)
            print("    [OK]")
        except Exception:
            print("    [INFO] clsact not found, already clean")

        print(f"[3] Removing prio qdisc from {IFACE}...")
        try:
            ip.tc("del", "prio", idx, handle="1:")
            print("    [OK]")
        except Exception:
            print("    [INFO] prio not found, already clean")

    print(f"[4] Removing pinned map...")
    if os.path.exists(MAP_PATH):
        os.unlink(MAP_PATH)
        print("    [OK] Map removed")
    else:
        print("    [INFO] Map not found, already clean")

    print("\n[DONE] Heartbeat Protector unloaded")

# ── Entry point ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "unload":
        unload()
    else:
        load()