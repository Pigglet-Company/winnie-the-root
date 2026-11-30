#!/usr/bin/env python3
"""Alta del sensor y envío de lotes al colector (H01; diseño §9, «Salud y control»).

El alta valida la huella SHA-256 del certificado del colector, recibida por otro canal, antes de
enviar el token. La clave privada del sensor se genera aquí y nunca sale de la máquina.

    python3 it/enroll.py --url https://collector:9443 --token … --pin <sha256> --dir /etc/winnie-sensor
    python3 it/enroll.py --url https://collector:9443 --dir /etc/winnie-sensor --renew
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import ssl
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


class EnrollError(Exception):
    pass


class DeliveryError(Exception):
    pass


def _conn(url: str, ctx: ssl.SSLContext) -> http.client.HTTPSConnection:
    u = urlsplit(url)
    return http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=10)


def enroll(url: str, token: str, pin_sha256: str, directory: Path) -> None:
    directory = Path(directory)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # la confianza la da la huella, comprobada antes de enviar nada
    c = _conn(url, ctx)
    try:
        c.connect()
        seen = hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
        if seen != pin_sha256.lower():
            raise EnrollError("la huella del colector no coincide: no se envía el token")
        key, csr = _key_and_csr()
        body = json.dumps({"token": token, "csr": csr})
        c.request("POST", "/v1/enroll", body=body, headers={"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
    except (OSError, http.client.HTTPException) as e:
        raise EnrollError(f"alta fallida: {type(e).__name__}") from None
    finally:
        c.close()
    if r.status != 200:
        raise EnrollError(f"alta rechazada: HTTP {r.status}")
    res = json.loads(data)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "ca.crt").write_text(res["ca"])
    _install(directory, key, res["cert"])


def renew(url: str, directory: Path) -> None:
    """Pide un certificado nuevo con el vigente (clave nueva). Un sensor revocado recibe EnrollError."""
    directory = Path(directory)
    key, csr = _key_and_csr()
    c = _conn(url, client_context(directory))
    try:
        c.request("POST", "/v1/renew", body=json.dumps({"csr": csr}), headers={"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
    except (OSError, http.client.HTTPException) as e:
        raise EnrollError(f"renovación fallida: {type(e).__name__}") from None
    finally:
        c.close()
    if r.status != 200:
        raise EnrollError(f"renovación rechazada: HTTP {r.status}")
    _install(directory, key, json.loads(data)["cert"])


def _key_and_csr() -> tuple[ec.EllipticCurvePrivateKey, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sensor")]))
           .sign(key, hashes.SHA256()))
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()


def _install(directory: Path, key: ec.EllipticCurvePrivateKey, cert_pem: str) -> None:
    """Cada fichero se sustituye por renombrado, así que ninguno queda truncado. Si el proceso se corta
    entre los dos renombrados, la pareja no casa y el sensor necesita un alta nueva."""
    for name, data, mode in (("sensor.key", key.private_bytes(serialization.Encoding.PEM,
                                                               serialization.PrivateFormat.PKCS8,
                                                               serialization.NoEncryption()), 0o600),
                             ("sensor.crt", cert_pem.encode(), 0o644)):
        tmp = directory / (name + ".new")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    os.replace(directory / "sensor.key.new", directory / "sensor.key")
    os.replace(directory / "sensor.crt.new", directory / "sensor.crt")


def client_context(directory: Path) -> ssl.SSLContext:
    directory = Path(directory)
    ctx = ssl.create_default_context(cafile=str(directory / "ca.crt"))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(directory / "sensor.crt", directory / "sensor.key")
    return ctx


def sender(url: str, directory: Path) -> Callable[[list[dict[str, Any]]], list[dict[str, Any]]]:
    ctx = client_context(directory)

    def post(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        c = _conn(url, ctx)
        try:
            c.request("POST", "/v1/batches", body=json.dumps({"items": items}, separators=(",", ":")),
                      headers={"Content-Type": "application/json"})
            r = c.getresponse()
            data = r.read()
        except (OSError, http.client.HTTPException) as e:
            raise DeliveryError(type(e).__name__) from None
        finally:
            c.close()
        if r.status != 200:
            raise DeliveryError(f"HTTP {r.status}")
        return json.loads(data)["results"]
    return post


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True)
    ap.add_argument("--token")
    ap.add_argument("--pin", help="SHA-256 del certificado del colector")
    ap.add_argument("--dir", required=True)
    ap.add_argument("--renew", action="store_true", help="renovar con el certificado vigente")
    a = ap.parse_args()
    if a.renew:
        renew(a.url, Path(a.dir))
        print("renovación completada")
        return
    if not (a.token and a.pin):
        ap.error("el alta necesita --token y --pin")
    enroll(a.url, a.token, a.pin, Path(a.dir))
    print("alta completada")


if __name__ == "__main__":
    main()
