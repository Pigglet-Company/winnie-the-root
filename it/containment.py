#!/usr/bin/env python3
"""Contención exterior del sensor IT (H02; diseño §1 «Supón control total del guest», «Control de flota»).

La matriz de conectividad de un sensor dice qué puede salir de su vNIC y qué puede llegarle. De ella salen:

  render   la ACL nftables para el hipervisor o la pasarela que enruta la vNIC, nunca para el guest:
           un sensor comprometido tiene root y desharía cualquier regla propia
  table    el nombre de la tabla del sensor, para `nft list table inet NOMBRE`
  observe  lectura del monitor de red: contadores de la tabla en la pasarela (--report la envía)
  cut      la misma tabla con todo descartado, conexiones abiertas incluidas (corte de zona)
  checks   lo que la sonda debe ver desde dentro de la VM: buzón abierto; pares, metadatos,
           gestión y terceros bloqueados, en IPv4 e IPv6
  probe    la sonda: conecta y distingue abierto, cerrado (alguien respondió, así que la ACL dejó
           pasar el paquete) y bloqueado (nadie respondió)

    python3 it/containment.py render matriz.json > winnie-S1.nft && nft -f winnie-S1.nft
    python3 it/containment.py cut matriz.json | nft -f -
    python3 it/containment.py probe matriz.json      # desde la VM del sensor; 1 si algo no cuadra
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
from typing import Any

METADATA = [ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fd00:ec2::254/128")]
THIRD_PARTIES = ["1.1.1.1", "2606:4700:4700::1111"]
NAME = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")   # nombre de interfaz Linux; nada que cierre comillas
IDENT = re.compile(r"^[A-Za-z0-9._-]{1,64}$")   # tenant y sensor, como en la API de gestión


def _host(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Sólo direcciones exactas: un prefijo abriría más destinos de los aprobados."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"se esperaba una dirección exacta, no {value!r}") from None
    if any(addr in net for net in METADATA if net.version == addr.version):
        raise ValueError(f"{addr} es un servicio de metadatos")
    return addr


def _port(rule: dict[str, Any]) -> tuple[str, int]:
    proto, port = rule.get("proto"), rule.get("port")
    if proto not in ("tcp", "udp") or not isinstance(port, int) or not 0 < port < 65536:
        raise ValueError(f"protocolo o puerto inválido: {rule!r}")
    return proto, port


def _fam(addr) -> str:
    return "ip" if addr.version == 4 else "ip6"


def validate(m: dict[str, Any]) -> dict[str, Any]:
    for key, rx in (("tenant", IDENT), ("sensor", IDENT), ("vnic", NAME)):
        if not isinstance(m.get(key), str) or not rx.match(m[key]):
            raise ValueError(f"{key} inválido")
    own = [_host(a) for a in m["addresses"]]
    if not own or len({a.version for a in own}) != len(own):
        raise ValueError("una dirección por familia")
    peers = {_host(p) for p in m.get("peers", [])}
    out = []
    for r in m["outbound"]:
        addr = _host(r["address"])
        if addr in peers or addr in own:
            raise ValueError(f"{addr} es un par o el propio sensor")
        out.append((str(r.get("name", "")), addr, *_port(r)))
    mgmt = [(_host(r["address"]), *_port(r)) for r in m.get("management", [])]
    decoy = [_port(r) for r in m["decoy"]]
    sources = [ipaddress.ip_network(s) for s in m["decoy_sources"]]
    return {"own": own, "out": out, "mgmt": mgmt, "decoy": decoy, "sources": sources, "peers": peers}


def table_name(m: dict[str, Any]) -> str:
    """Una tabla por (tenant, sensor). La huella evita que dos parejas distintas compartan nombre y que
    cargar la ACL de un sensor borre la de otro."""
    return "winnie_" + hashlib.sha256(f"{m['tenant']}\0{m['sensor']}".encode()).hexdigest()[:16]


def render(m: dict[str, Any], cut: bool = False) -> str:
    v = validate(m)
    table, vnic = table_name(m), m["vnic"]
    if cut:
        from_sensor = to_sensor = ['counter drop comment "corte"']
    else:
        from_sensor = []
        for fam, nfproto in (("ip", "ipv4"), ("ip6", "ipv6")):
            mine = [a for a in v["own"] if _fam(a) == fam]
            label = "IPv4" if fam == "ip" else "IPv6"
            from_sensor.append(f'{fam} saddr != {mine[0]} counter drop comment "suplantación"' if mine else
                               f'meta nfproto {nfproto} counter drop comment "sin {label} aprobado"')
        from_sensor.append("ct state established,related accept")
        from_sensor += [f"{_fam(a)} daddr {a} {proto} dport {port} ct state new accept" for _, a, proto, port in v["out"]]
        from_sensor.append('counter drop comment "salida no aprobada"')
        to_sensor = ["ct state established,related accept"]
        to_sensor += [f"{_fam(a)} saddr {a} {proto} dport {port} ct state new accept" for a, proto, port in v["mgmt"]]
        to_sensor += [f"{_fam(net)} saddr {net} {proto} dport {port} ct state new accept"
                      for net in v["sources"] for proto, port in v["decoy"]]
        to_sensor.append('counter drop comment "entrada no aprobada"')

    def chain(name, rules):
        return f"\tchain {name} {{\n" + "".join(f"\t\t{r}\n" for r in rules) + "\t}\n"

    # Declarar, borrar y volver a definir hace la carga idempotente y atómica (un solo `nft -f`).
    return (f"table inet {table}\ndelete table inet {table}\n"
            f"# Sensor {m['tenant']}/{m['sensor']}: aplicar en el hipervisor o la pasarela, nunca en el guest.\n"
            f"table inet {table} {{\n"
            "\tchain forward {\n\t\ttype filter hook forward priority -10; policy accept;\n"
            f'\t\tiifname "{vnic}" counter jump from_sensor\n\t\toifname "{vnic}" counter jump to_sensor\n\t}}\n'
            + chain("from_sensor", from_sensor) + chain("to_sensor", to_sensor) + "}\n")


def observe(m: dict[str, Any]) -> dict[str, Any]:
    """Lectura del monitor de red: los contadores de la tabla del sensor en la pasarela. Es la fuente
    de salud que el guest no controla: paquetes que salen y entran por la vNIC y descartes por regla."""
    import subprocess
    validate(m)
    listing = subprocess.run(["nft", "-j", "list", "table", "inet", table_name(m)],
                             capture_output=True, text=True, check=True).stdout
    seen: dict[str, Any] = {"from_sensor": 0, "to_sensor": 0, "dropped": {}}
    for item in json.loads(listing)["nftables"]:
        rule = item.get("rule")
        if not rule:
            continue
        packets = sum(e["counter"]["packets"] for e in rule["expr"] if isinstance(e, dict) and "counter" in e)
        target = next((e["jump"]["target"] for e in rule["expr"] if isinstance(e, dict) and "jump" in e), None)
        if rule["chain"] == "forward" and target in ("from_sensor", "to_sensor"):
            seen[target] += packets
        elif "comment" in rule:
            seen["dropped"][rule["comment"]] = seen["dropped"].get(rule["comment"], 0) + packets
    return seen


def report(url: str, sensor: str, seen: dict[str, Any], token: str, cafile: str | None) -> None:
    """POST /api/v1/sensors/{sensor}/network con la cuenta de servicio `monitor`."""
    import ssl
    import urllib.request
    req = urllib.request.Request(f"{url.rstrip('/')}/api/v1/sensors/{sensor}/network", method="POST",
                                 data=json.dumps(seen).encode(),
                                 headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10, context=ssl.create_default_context(cafile=cafile)):
        pass


def checks(m: dict[str, Any]) -> list[dict[str, Any]]:
    """Lo que la sonda debe ver desde dentro de la VM del sensor."""
    # Sin IPv6 aprobado también se prueba IPv6: la ACL lo descarta entero.
    v = validate(m)
    out = [{"host": str(a), "port": port, "expect": "open", "why": name}
           for name, a, proto, port in v["out"] if proto == "tcp"]
    port = next((c["port"] for c in out), 443)
    blocked = [(str(p), "par") for p in v["peers"]]
    blocked += [("169.254.169.254", "metadatos"), ("fd00:ec2::254", "metadatos")]
    blocked += [(str(a), "gestión") for a, _, _ in v["mgmt"]]
    blocked += [(h, "tercero") for h in THIRD_PARTIES]
    for host, why in blocked:
        out.append({"host": host, "port": port, "expect": "blocked", "why": why})
    return out


def _connect(host: str, port: int, timeout: float) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError as e:   # timeout o sin ruta: nadie respondió
        if isinstance(e, TimeoutError) or e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EACCES,
                                                      errno.EPERM, errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
            return "blocked"
        raise


def probe(targets: list[dict[str, Any]], timeout: float = 3.0) -> list[dict[str, Any]]:
    out = []
    for t in targets:
        got = _connect(t["host"], t["port"], timeout)
        out.append(t | {"got": got, "ok": got == t["expect"]})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("render", "cut", "table", "observe", "checks", "probe"))
    ap.add_argument("matrix")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--report", metavar="URL", help="observe: envía la lectura a la API de gestión "
                    "(token de la cuenta monitor en WINNIE_MONITOR_TOKEN)")
    ap.add_argument("--cafile", help="observe --report: CA del certificado de la API de gestión")
    a = ap.parse_args()
    with open(a.matrix, encoding="utf-8") as f:
        m = json.load(f)
    if a.action in ("render", "cut"):
        sys.stdout.write(render(m, cut=a.action == "cut"))
        return 0
    if a.action == "table":
        validate(m)
        print(table_name(m))
        return 0
    if a.action == "observe":
        seen = observe(m)
        if a.report:
            report(a.report, m["sensor"], seen, os.environ["WINNIE_MONITOR_TOKEN"], a.cafile)
        json.dump(seen, sys.stdout, ensure_ascii=False)
        print()
        return 0
    if a.action == "checks":
        json.dump(checks(m), sys.stdout, ensure_ascii=False, indent=1)
        return 0
    results = probe(checks(m), a.timeout)
    for r in results:
        print(f"{'OK ' if r['ok'] else 'MAL'} {r['why']:<10} {r['host']}:{r['port']} esperado={r['expect']} visto={r['got']}")
    return 0 if all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
