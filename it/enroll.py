#!/usr/bin/env python3
"""Alta del sensor y envío de lotes al colector (H01; diseño §9, «Salud y control»).

El alta valida la huella SHA-256 del certificado del colector, recibida por otro canal, antes de
enviar el token. La clave privada del sensor se genera aquí y nunca sale de la máquina.

    python3 it/enroll.py --url https://collector:9443 --token … --pin <sha256> --dir /etc/winnie-sensor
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
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sensor")]))
               .sign(key, hashes.SHA256()))
        body = json.dumps({"token": token, "csr": csr.public_bytes(serialization.Encoding.PEM).decode()})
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
    fd = os.open(directory / "sensor.key", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    (directory / "sensor.crt").write_text(res["cert"])
    (directory / "ca.crt").write_text(res["ca"])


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
    ap.add_argument("--token", required=True)
    ap.add_argument("--pin", required=True, help="SHA-256 del certificado del colector")
    ap.add_argument("--dir", required=True)
    a = ap.parse_args()
    enroll(a.url, a.token, a.pin, Path(a.dir))
    print("alta completada")


if __name__ == "__main__":
    main()
