"""Verificación de tokens OIDC (JWT) del IdP del cliente para el plano de gestión (H02; diseño §9).

Sólo firmas asimétricas con una clave del JWKS configurado (ES256, RS256); nunca `none` ni HMAC.
Comprueba emisor, audiencia y vigencia. MFA y permisos los decide quien llama (admin.py).
"""
from __future__ import annotations

import base64
import binascii
import json
import time
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

LEEWAY_S = 60


class AuthError(Exception):
    pass


def _b64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _int(s: str) -> int:
    return int.from_bytes(_b64(s), "big")


def _load(jwk: dict[str, Any]):
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        return "ES256", ec.EllipticCurvePublicNumbers(_int(jwk["x"]), _int(jwk["y"]), ec.SECP256R1()).public_key()
    if jwk.get("kty") == "RSA":
        return "RS256", rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])).public_key()
    return None, None


class Verifier:
    def __init__(self, jwks: dict[str, Any], issuer: str, audience: str, now: Callable[[], float] = time.time):
        self.issuer, self.audience, self.now = issuer, audience, now
        self.keys = {}
        for jwk in jwks.get("keys", []):
            alg, key = _load(jwk)
            if key is not None and jwk.get("use", "sig") == "sig":
                self.keys[jwk.get("kid")] = (alg, key)

    def verify(self, token: str) -> dict[str, Any]:
        try:
            head_b64, body_b64, sig_b64 = token.split(".")
            head, claims, sig = json.loads(_b64(head_b64)), json.loads(_b64(body_b64)), _b64(sig_b64)
        except (ValueError, binascii.Error):
            raise AuthError("malformed") from None
        if not isinstance(head, dict) or not isinstance(claims, dict):
            raise AuthError("malformed")
        alg, key = self.keys.get(head.get("kid"), (None, None))
        if key is None or head.get("alg") != alg:
            raise AuthError("unknown_key_or_alg")
        signed = f"{head_b64}.{body_b64}".encode()
        try:
            if alg == "ES256":
                if len(sig) != 64:
                    raise AuthError("bad_signature")
                der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
                key.verify(der, signed, ec.ECDSA(hashes.SHA256()))
            else:
                key.verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature:
            raise AuthError("bad_signature") from None
        now = self.now()
        aud = claims.get("aud")
        if claims.get("iss") != self.issuer or self.audience not in (aud if isinstance(aud, list) else [aud]):
            raise AuthError("wrong_issuer_or_audience")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] + LEEWAY_S < now:
            raise AuthError("expired")
        if isinstance(claims.get("nbf"), (int, float)) and claims["nbf"] - LEEWAY_S > now:
            raise AuthError("not_yet_valid")
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise AuthError("no_subject")
        return claims
