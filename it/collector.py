#!/usr/bin/env python3
"""Colector del piloto IT (H01; diseño §9, «Frontera de persistencia» y «Salud y control»).

HTTPS con certificados de cliente. Dos rutas:

  POST /v1/enroll   alta inicial: token de un uso + CSR → certificado corto (CN=sensor, O=tenant).
                    El sensor valida antes la huella del certificado del colector.
  POST /v1/batches  lote de hasta 100 ítems. Sensor y tenant salen del certificado, nunca del
                    cuerpo; la revocación se consulta en cada petición. Resultado por ítem tras commit.

Los límites se aplican con la cabecera, antes de leer el cuerpo.

    python3 it/collector.py init --pki /srv/winnie-pki --host collector.example
    python3 it/collector.py token --dsn ... --tenant T1 --sensor S1
    python3 it/collector.py serve --dsn ... --pki /srv/winnie-pki --receipt-key /srv/winnie-receipt.key
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import logging
import os
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID

import retention
from agent import HEARTBEAT_S, MAX_BATCH_BYTES, MAX_ITEMS
from serving import Bounded
from store import Store, new_signing_key

__all__ = ["Pki", "Store", "new_signing_key", "serve", "CERT_DAYS", "MAX_REQUEST"]

CERT_DAYS = 7                         # certificado corto de sensor
MAX_REQUEST = 2 * MAX_BATCH_BYTES     # 1 MiB de ítems más la expansión de base64 y JSON
MAX_ENROLL = 16 * 1024
log = logging.getLogger("winnie.it.collector")


def _write(path: Path, data: bytes, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if private else 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _name(cn: str, org: str | None = None) -> x509.Name:
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    return x509.Name(attrs)


def _aki(ca_public_key) -> x509.AuthorityKeyIdentifier:
    return x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_public_key)


class Pki:
    """CA interna de sensores y certificado de servidor del colector."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.ca_cert_path, self.server_cert_path = self.root / "ca.crt", self.root / "server.crt"
        self.ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        self.ca_key = serialization.load_pem_private_key((self.root / "ca.key").read_bytes(), None)

    @classmethod
    def create(cls, root: Path, hostnames: list[str]) -> "Pki":
        root, now = Path(root), datetime.now(timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca = (x509.CertificateBuilder().subject_name(_name("winnie-it-ca")).issuer_name(_name("winnie-it-ca"))
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                           data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                           crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
              .sign(ca_key, hashes.SHA256()))
        srv_key = ec.generate_private_key(ec.SECP256R1())
        sans: list[x509.GeneralName] = []
        for h in hostnames:
            try:
                sans.append(x509.IPAddress(ipaddress.ip_address(h)))
            except ValueError:
                sans.append(x509.DNSName(h))
        srv = (x509.CertificateBuilder().subject_name(_name(hostnames[0])).issuer_name(ca.subject)
               .public_key(srv_key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=90))
               .add_extension(x509.SubjectAlternativeName(sans), critical=False)
               .add_extension(_aki(ca_key.public_key()), critical=False)
               .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
               .sign(ca_key, hashes.SHA256()))
        pem = serialization.Encoding.PEM
        pkcs8 = dict(encoding=pem, format=serialization.PrivateFormat.PKCS8,
                     encryption_algorithm=serialization.NoEncryption())
        _write(root / "ca.key", ca_key.private_bytes(**pkcs8), private=True)
        _write(root / "ca.crt", ca.public_bytes(pem))
        _write(root / "server.key", srv_key.private_bytes(**pkcs8), private=True)
        _write(root / "server.crt", srv.public_bytes(pem))
        return cls(root)

    def server_fingerprint(self) -> str:
        """SHA-256 del certificado de servidor (DER): se entrega al sensor por otro canal."""
        cert = x509.load_pem_x509_certificate(self.server_cert_path.read_bytes())
        return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

    def sign_csr(self, csr_pem: bytes, tenant_id: str, sensor_id: str) -> x509.Certificate:
        csr = x509.load_pem_x509_csr(csr_pem)
        if not csr.is_signature_valid:
            raise ValueError("csr")
        now = datetime.now(timezone.utc)
        return (x509.CertificateBuilder().subject_name(_name(sensor_id, tenant_id)).issuer_name(self.ca_cert.subject)
                .public_key(csr.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=CERT_DAYS))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .add_extension(_aki(self.ca_key.public_key()), critical=False)
                .sign(self.ca_key, hashes.SHA256()))

    def server_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(self.server_cert_path, self.root / "server.key")
        ctx.load_verify_locations(self.ca_cert_path)
        ctx.verify_mode = ssl.CERT_OPTIONAL   # /v1/enroll llega sin certificado; /v1/batches lo exige
        return ctx


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10
    store: Store
    pki: Pki
    profile_key: Ed25519PublicKey | None

    def log_message(self, fmt: str, *args: Any) -> None:   # sin rutas ni cuerpos en el log
        pass

    def reply(self, status: int, obj: Any = None, close: bool = False) -> None:
        body = json.dumps(obj if obj is not None else {}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def read_json(self, limit: int) -> Any:
        length = self.headers.get("Content-Length", "")
        if "Transfer-Encoding" in self.headers or not length.isdigit():
            self.reply(411, {"error": "length_required"}, close=True)
            return None
        if int(length) > limit:
            self.reply(413, {"error": "too_large"}, close=True)
            return None
        try:
            return json.loads(self.rfile.read(int(length)))
        except ValueError:
            self.reply(400, {"error": "malformed"}, close=True)
            return None

    def do_POST(self) -> None:
        if self.path == "/v1/batches":
            self.batches()
        elif self.path == "/v1/enroll":
            self.enroll()
        elif self.path == "/v1/renew":
            self.renew()
        elif self.path == "/v1/profile/status":
            self.profile_status()
        else:
            self.reply(404, {"error": "not_found"}, close=True)

    def do_GET(self) -> None:
        if self.path == "/v1/profile":
            self.profile()
        else:
            self.reply(404, {"error": "not_found"}, close=True)

    # -- buzón declarativo: el sensor recoge el perfil deseado firmado e informa del resultado --------
    def profile(self) -> None:
        ident = self.identity()
        if ident is None:
            return
        desired = self.store.profile_state(ident["tenant_id"], ident["sensor_id"])["desired"]
        if desired is None:
            self.reply(404, {"error": "no_profile"})
            return
        self.reply(200, {"document": desired["document"], "signature": desired["signature"]})

    def profile_status(self) -> None:
        ident = self.identity()
        if ident is None:
            return
        body = self.read_json(MAX_ENROLL)
        if body is None:
            return
        rev, state, reason = (body.get(k) for k in ("revision", "state", "reason")) if isinstance(body, dict) \
            else (None, None, None)
        if (not isinstance(rev, int) or state not in ("applied", "error")
                or not (reason is None or isinstance(reason, str) and len(reason) <= 128)):
            self.reply(400, {"error": "malformed"}, close=True)
            return
        ok = self.store.profile_report(ident["tenant_id"], ident["sensor_id"], rev, state, reason)
        self.reply(200 if ok else 404, {} if ok else {"error": "unknown_revision"})

    def identity(self) -> dict[str, str] | None:
        der = self.connection.getpeercert(binary_form=True)
        if not der:
            self.reply(401, {"error": "client_certificate_required"}, close=True)
            return None
        cert = x509.load_der_x509_certificate(der)
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        org = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        if not (cn and org) or not self.store.cert_active(format(cert.serial_number, "x"), org[0].value, cn[0].value):
            self.reply(403, {"error": "certificate_not_active"}, close=True)
            return None
        return {"tenant_id": org[0].value, "sensor_id": cn[0].value, "serial": format(cert.serial_number, "x"),
                "peer_cert_sha256": hashlib.sha256(der).hexdigest()}

    def batches(self) -> None:
        ident = self.identity()
        if ident is None:
            return
        body = self.read_json(MAX_REQUEST)
        if body is None:
            return
        items = body.get("items") if isinstance(body, dict) else None
        if not isinstance(items, list):
            self.reply(400, {"error": "malformed"}, close=True)
            return
        if len(items) > MAX_ITEMS:
            self.reply(413, {"error": "too_many_items"}, close=True)
            return
        self.reply(200, {"results": self.store.ingest(ident, items)})

    def enroll(self) -> None:
        body = self.read_json(MAX_ENROLL)
        if body is None:
            return
        if not isinstance(body, dict) or not isinstance(body.get("token"), str) or not isinstance(body.get("csr"), str):
            self.reply(400, {"error": "malformed"}, close=True)
            return
        who = self.store.redeem_token(body["token"])
        if who is None:
            self.reply(403, {"error": "token_invalid"}, close=True)
            return
        try:
            cert = self.pki.sign_csr(body["csr"].encode(), *who)
        except ValueError:
            self.reply(400, {"error": "csr_invalid"}, close=True)
            return
        self.store.record_cert(format(cert.serial_number, "x"), who[0], who[1], cert.not_valid_after_utc)
        log.info("alta de sensor %s/%s", *who)
        pem = serialization.Encoding.PEM
        res = {"cert": cert.public_bytes(pem).decode(), "ca": self.pki.ca_cert.public_bytes(pem).decode()}
        if self.profile_key is not None:
            res["profile_key"] = self.profile_key.public_bytes(
                pem, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        self.reply(200, res)


    def renew(self) -> None:
        """Renovación con el certificado vigente: misma identidad, certificado nuevo, el anterior se retira.
        Un sensor revocado no puede renovar: necesita un alta nueva."""
        ident = self.identity()
        if ident is None:
            return
        body = self.read_json(MAX_ENROLL)
        if body is None:
            return
        if not isinstance(body, dict) or not isinstance(body.get("csr"), str):
            self.reply(400, {"error": "malformed"}, close=True)
            return
        try:
            cert = self.pki.sign_csr(body["csr"].encode(), ident["tenant_id"], ident["sensor_id"])
        except ValueError:
            self.reply(400, {"error": "csr_invalid"}, close=True)
            return
        if not self.store.replace_cert(ident["serial"], format(cert.serial_number, "x"), ident["tenant_id"],
                                       ident["sensor_id"], cert.not_valid_after_utc):
            self.reply(403, {"error": "certificate_not_active"}, close=True)
            return
        log.info("renovación de sensor %s/%s", ident["tenant_id"], ident["sensor_id"])
        self.reply(200, {"cert": cert.public_bytes(serialization.Encoding.PEM).decode()}, close=True)


class Server(Bounded, ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], handler: type, ctx: ssl.SSLContext):
        self.ctx = ctx
        super().__init__(addr, handler)

    def get_request(self):
        # El handshake no se hace aquí (hilo de aceptación): un cliente lento bloquearía a todos.
        sock, addr = super().get_request()
        sock.settimeout(10)
        return self.ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def finish_request(self, request, client_address):
        request.do_handshake()   # ya en el hilo de la conexión
        super().finish_request(request, client_address)

    def handle_error(self, request, client_address):
        log.warning("conexión terminada con error")


def serve(host: str, port: int, store: Store, pki: Pki, profile_key: Ed25519PublicKey | None = None) -> Server:
    """`profile_key`: clave pública de perfiles de la gestión; se entrega al sensor en el alta."""
    handler = type("BoundHandler", (Handler,), {"store": store, "pki": pki, "profile_key": profile_key})
    return Server((host, port), handler, pki.server_context())


def main() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init", help="crea CA, certificado de servidor y clave de recibos")
    i.add_argument("--pki", required=True)
    i.add_argument("--host", action="append", required=True)
    i.add_argument("--receipt-key", required=True)
    t = sub.add_parser("token", help="token de alta de un uso (caduca en 1 h)")
    r = sub.add_parser("revoke", help="revoca los certificados de un sensor")
    for p in (t, r):
        p.add_argument("--dsn", required=True)
        p.add_argument("--tenant", required=True)
        p.add_argument("--sensor", required=True)
    r.add_argument("--receipt-key", required=True, help="clave del colector: firma la revocación en el registro")
    s = sub.add_parser("serve")
    s.add_argument("--dsn", required=True)
    s.add_argument("--pki", required=True)
    s.add_argument("--receipt-key", required=True)
    s.add_argument("--collector-id", default="C1")
    s.add_argument("--profile-pub", help="clave pública Ed25519 de perfiles de la gestión (PEM)")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=9443)
    a = ap.parse_args()
    if a.cmd == "init":
        pki = Pki.create(Path(a.pki), a.host)
        key = new_signing_key().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption())
        _write(Path(a.receipt_key), key, private=True)
        print(f"huella del colector (entrégala al sensor por otro canal): {pki.server_fingerprint()}")
        return
    if a.cmd in ("token", "revoke"):
        key = serialization.load_pem_private_key(Path(a.receipt_key).read_bytes(), None) if a.cmd == "revoke" \
            else new_signing_key()
        if not isinstance(key, Ed25519PrivateKey):
            ap.error("la clave de recibos debe ser Ed25519")
        st = Store(a.dsn, "cli", key)
        st.migrate()
        print(st.create_token(a.tenant, a.sensor) if a.cmd == "token" else f"revocados: {st.revoke(a.tenant, a.sensor)}")
        return
    key = serialization.load_pem_private_key(Path(a.receipt_key).read_bytes(), None)
    if not isinstance(key, Ed25519PrivateKey):
        ap.error("la clave de recibos debe ser Ed25519")
    st = Store(a.dsn, a.collector_id, key)
    st.migrate()
    log.info("colector %s en %s:%d", a.collector_id, a.host, a.port)
    pkey = serialization.load_pem_public_key(Path(a.profile_pub).read_bytes()) if a.profile_pub else None
    if pkey is not None and not isinstance(pkey, Ed25519PublicKey):
        ap.error("la clave de perfiles debe ser Ed25519")
    threading.Thread(target=watchdog, args=(st,), daemon=True).start()
    threading.Thread(target=retention_job, args=(st,), daemon=True).start()
    serve(a.host, a.port, st, Pki(Path(a.pki)), pkey).serve_forever()


def watchdog(st: Store, period: float = HEARTBEAT_S) -> None:
    """Vigilancia de visibilidad: cada periodo de latido, registra los vencimientos nuevos."""
    while True:
        time.sleep(period)
        try:
            for eid in st.watch():
                log.warning("visibilidad: latido vencido, aviso %s", eid)
        except psycopg.Error as e:   # la base no responde: se reintenta en el siguiente periodo
            log.warning("visibilidad: vigilancia aplazada (%s)", type(e).__name__)


def retention_job(st: Store, period: float = 3600) -> None:
    """Caducidad (diseño §10): cada hora aplica los plazos del inventario y anota las lápidas."""
    while True:
        try:
            done = {k: n for k, n in retention.expire(st).items() if n}
            if done:
                log.info("caducidad: %s", done)
        except psycopg.Error as e:
            log.warning("caducidad: aplazada (%s)", type(e).__name__)
        except Exception:   # p. ej. un fichero de backup sin permiso: el hilo sigue y se reintenta
            log.exception("caducidad: pasada fallida")
        time.sleep(period)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    main()
