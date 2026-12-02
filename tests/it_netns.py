"""Banco de red para la ACL del sensor: se ejecuta como `unshare -rn python3 it_netns.py MATRIZ RESULTADO [acl|sin_acl]`.

Este espacio de red hace de pasarela. Dos hijos: el sensor (dirección /32, todo su tráfico pasa por la
pasarela, como una vNIC enrutada) y «el mundo» (AnyIP: acepta en cualquier dirección, así que sin ACL todo
responde y lo que se bloquea lo bloquea la ACL). Escribe en RESULTADO un JSON con lo observado.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "it"))
import containment  # noqa: E402

PORTS = (22, 8443, 9443)
# Lo que «el mundo» atiende (AnyIP): buzón, gestión, par, metadatos, terceros y un origen ajeno.
# El sensor (10.20.0.5, fd20::5) queda fuera: sus respuestas tienen que volver por la pasarela.
WORLD = ("10.30.0.0/16", "10.20.0.6/32", "169.254.0.0/16", "1.0.0.0/8", "192.0.2.0/24",
         "fd30::/16", "fd00:ec2::/32", "2606:4700::/32")


def sh(*cmds, ns=None):
    for c in cmds:
        argv = c.split()
        if ns:
            argv = ["nsenter", "-t", str(ns), "-n", "--preserve-credentials"] + argv
        subprocess.run(argv, check=True)


def in_ns(pid, fn, *args):
    """Ejecuta fn en el espacio de red de pid desde un hilo propio (setns es por hilo)."""
    out = {}

    def run():
        fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
        os.setns(fd, os.CLONE_NEWNET)
        os.close(fd)
        out["r"] = fn(*args)
    t = threading.Thread(target=run)
    t.start()
    t.join()
    return out["r"]


def listen_all(received):
    """En el mundo: escucha en cualquier dirección v4/v6 y apunta lo que llega por cada conexión."""
    socks = []
    for port in PORTS:
        s = socket.socket(socket.AF_INET6)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(("::", port))
        s.listen()
        socks.append(s)

    def serve(s):
        while True:
            c, _ = s.accept()
            threading.Thread(target=lambda c=c: received.append(c.recv(64)), daemon=True).start()
    for s in socks:
        threading.Thread(target=serve, args=(s,), daemon=True).start()


def connect_from(src, host, port, timeout=0.5):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam)
    s.settimeout(timeout)
    try:
        if src:
            s.bind((src, 0))
        s.connect((host, port))
        return "open", s
    except ConnectionRefusedError:
        s.close()
        return "closed", None
    except OSError:
        s.close()
        return "blocked", None


def main():
    matrix_path, result_path, mode = sys.argv[1], sys.argv[2], sys.argv[3]
    m = json.load(open(matrix_path))
    sen = subprocess.Popen(["unshare", "-n", "sleep", "60"])
    world = subprocess.Popen(["unshare", "-n", "sleep", "60"])
    time.sleep(0.2)
    try:
        sh("ip link set lo up",
           f"ip link add {m['vnic']} type veth peer name eth0 netns {sen.pid}",
           f"ip link add vworld type veth peer name eth0 netns {world.pid}",
           f"ip addr add 10.20.0.1/32 dev {m['vnic']}", f"ip addr add fd20::1/128 dev {m['vnic']} nodad",
           f"ip link set {m['vnic']} up", "ip addr add 10.99.0.1/30 dev vworld",
           "ip addr add fd99::1/64 dev vworld nodad", "ip link set vworld up",
           f"ip route add 10.20.0.5/32 dev {m['vnic']}", f"ip route add 10.20.0.99/32 dev {m['vnic']}",
           f"ip -6 route add fd20::5/128 dev {m['vnic']}",
           "ip route add default via 10.99.0.2", "ip -6 route add default via fd99::2")
        with open("/proc/sys/net/ipv4/ip_forward", "w") as f:
            f.write("1")
        with open("/proc/sys/net/ipv6/conf/all/forwarding", "w") as f:
            f.write("1")
        sh("ip link set lo up", "ip addr add 10.20.0.5/32 dev eth0", "ip addr add 10.20.0.99/32 dev eth0",
           "ip addr add fd20::5/128 dev eth0 nodad", "ip link set eth0 up", "ip route add 10.20.0.1 dev eth0",
           "ip route add default via 10.20.0.1 src 10.20.0.5", "ip -6 route add fd20::1 dev eth0",
           "ip -6 route add default via fd20::1 src fd20::5", ns=sen.pid)
        sh("ip link set lo up", "ip addr add 10.99.0.2/30 dev eth0", "ip addr add fd99::2/64 dev eth0 nodad",
           "ip link set eth0 up", "ip route add default via 10.99.0.1", "ip -6 route add default via fd99::1",
           *[f"ip route add local {n} dev lo" for n in WORLD], ns=world.pid)
        # Las direcciones de enlace IPv6 pasan ~1 s en DAD; hasta entonces no hay descubrimiento de vecinos.
        deadline = time.time() + 5
        while time.time() < deadline and any(
                subprocess.run((["nsenter", "-t", str(pid), "-n", "--preserve-credentials"] if pid else [])
                               + ["ip", "-6", "addr", "show", "tentative"], capture_output=True).stdout
                for pid in (None, sen.pid, world.pid)):
            time.sleep(0.1)
        received = []
        in_ns(world.pid, listen_all, received)
        time.sleep(0.3)
        if mode == "acl":
            subprocess.run(["nft", "-f", "-"], input=containment.render(m), text=True, check=True)
        out = {"egress": [], "ingress": []}
        for c in containment.checks(m):
            got, s = in_ns(sen.pid, connect_from, None, c["host"], c["port"])
            if s:
                s.close()
            out["egress"].append(c | {"got": got})
        got, s = in_ns(sen.pid, connect_from, "10.20.0.99", "10.30.0.10", 9443)
        out["spoofed"] = got
        if s:
            s.close()
        # Entrada: el sensor escucha en 22, 8443 y 9443; el mundo conecta desde varios orígenes.
        in_ns(sen.pid, listen_all, [])
        time.sleep(0.2)
        for src, port in (("10.30.0.20", 22), ("10.30.0.10", 22), ("10.30.0.10", 8443), ("192.0.2.50", 8443)):
            got, s = in_ns(world.pid, connect_from, src, "10.20.0.5", port)
            if s:
                s.close()
            out["ingress"].append({"from": src, "port": port, "got": got})
        if mode == "acl":   # lo que ve el monitor de red en la pasarela, fuera del guest
            out["observed"] = containment.observe(m)
        # Corte: una conexión abierta al buzón deja de entregar en cuanto se aplica.
        got, s = in_ns(sen.pid, connect_from, None, "10.30.0.10", 9443)
        out["cut"] = {"before": got}
        if s:
            received.clear()
            s.sendall(b"antes")
            time.sleep(0.3)
            out["cut"]["delivered_before"] = b"antes" in received
            subprocess.run(["nft", "-f", "-"], input=containment.render(m, cut=True), text=True, check=True)
            s.sendall(b"despues")
            time.sleep(0.5)
            out["cut"]["delivered_after"] = any(b"despues" in r for r in received)
            s.close()
            out["cut"]["new_after"] = in_ns(sen.pid, connect_from, None, "10.30.0.10", 9443)[0]
        json.dump(out, open(result_path, "w"))
    finally:
        sen.kill()
        world.kill()


if __name__ == "__main__":
    main()
