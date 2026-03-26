
import os, sys, subprocess
from pyroute2 import IPRoute

IFACE    = "eth0"
BPF_OBJ  = "heartbeat_protector.o"
MAP_PATH = "/sys/fs/bpf/priority_ports"

PRIORITY_PORTS = {
    179:  7,
    2380: 7,
    8300: 7,
    2379: 6,
    6443: 5,
    2181: 6,
}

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

def load():
    if os.geteuid() != 0:
        sys.exit("[ERROR] Must run as root")

    if not os.path.exists(BPF_OBJ):
        sys.exit(f"[ERROR] {BPF_OBJ} not found — run make first")

    # mount bpf filesystem
    print("[1] Mounting BPF filesystem...")
    mount_bpffs()

    with IPRoute() as ip:

        # get interface index
        idx = ip.link_lookup(ifname=IFACE)[0]
        print(f"[2] Interface {IFACE} index = {idx}")

        # clean up existing qdiscs
        print(f"[3] Cleaning up existing qdiscs on {IFACE}...")
        try:
            ip.tc("del", "prio", idx, handle="1:")
        except Exception:
            pass
        try:
            ip.tc("del", "clsact", idx)
        except Exception:
            pass
        # add prio qdisc as root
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

        # add clsact qdisc
        print(f"[5] Adding clsact qdisc on {IFACE}...")
        ip.tc(
            "add",
            "clsact",
            idx,
        )
        print(f"    [OK] clsact qdisc added")

        # attach BPF program to egress hook, the hook stamps priority on every outgoing packet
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

    # load map entries
    load_map_entries()

    print(f"\n[READY] Heartbeat Protector active on {IFACE}")
    print(f"        clsact  → runs BPF program  → stamps skb->priority")
    print(f"        prio    → reads priority    → transmits band 1 first")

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

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "unload":
        unload()
    else:
        load()