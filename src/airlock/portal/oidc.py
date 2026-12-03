"""OpenID Connect relying party for ROeID / eIDAS (SPEC § 4.1 method E, M8).

Authorization code flow with PKCE (S256), ``state`` and ``nonce``. The ID token is checked
here without a JWT library: signature (RS256, PS256 or ES256 against the provider's JWKS,
via ``cryptography``), ``iss``, ``aud``/``azp``, ``exp``, ``iat`` and ``nonce``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from airlock.config import PortalSettings

LEEWAY = 120  # seconds of clock skew
JWKS_TTL = 3600


class OidcError(Exception):
    """The provider's answer cannot be trusted; the sign-in is refused."""


def b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def pkce() -> tuple[str, str]:
    """(verifier, S256 challenge)."""
    verifier = secrets.token_urlsafe(48)
    return verifier, b64url(hashlib.sha256(verifier.encode()).digest())


def _int(value: str) -> int:
    return int.from_bytes(b64url_decode(value), "big")


def public_key(jwk: dict[str, Any]) -> rsa.RSAPublicKey | ec.EllipticCurvePublicKey:
    if jwk.get("kty") == "RSA":
        return rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])).public_key()
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        return ec.EllipticCurvePublicNumbers(_int(jwk["x"]), _int(jwk["y"]), ec.SECP256R1()).public_key()
    raise OidcError("unsupported key type")


def _verify_signature(alg: str, key: object, signed: bytes, signature: bytes) -> None:
    try:
        if alg == "RS256" and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "PS256" and isinstance(key, rsa.RSAPublicKey):
            key.verify(
                signature,
                signed,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
        elif alg == "ES256" and isinstance(key, ec.EllipticCurvePublicKey):
            if len(signature) != 64:
                raise OidcError("bad ES256 signature length")
            der = encode_dss_signature(
                int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            )
            key.verify(der, signed, ec.ECDSA(hashes.SHA256()))
        else:
            raise OidcError("algorithm and key do not fit")
    except InvalidSignature as exc:
        raise OidcError("bad signature") from exc


@dataclass
class Client:
    settings: PortalSettings
    http: httpx.Client
    _jwks: dict[str, Any] = field(default_factory=dict)
    _jwks_at: float = 0.0

    @property
    def ready(self) -> bool:
        s = self.settings
        return bool(
            s.eid_enabled
            and s.eid_issuer
            and s.eid_authorize_url
            and s.eid_token_url
            and s.eid_jwks_url
            and s.eid_client_id
            and s.eid_key.get_secret_value()
        )

    def redirect_uri(self) -> str:
        return self.settings.public_origin.rstrip("/") + "/eid/callback"

    def authorize_url(self, *, state: str, nonce: str, challenge: str, locale: str) -> str:
        query = {
            "response_type": "code",
            "client_id": self.settings.eid_client_id,
            "redirect_uri": self.redirect_uri(),
            "scope": self.settings.eid_scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "ui_locales": locale,
        }
        return f"{self.settings.eid_authorize_url}?{urlencode(query)}"

    def exchange(self, code: str, verifier: str) -> str:
        """Code → ID token (client_secret_basic)."""
        secret = self.settings.eid_client_secret.get_secret_value()
        auth: httpx.Auth | httpx._client.UseClientDefault = (
            httpx.BasicAuth(self.settings.eid_client_id, secret) if secret else httpx.USE_CLIENT_DEFAULT
        )
        try:
            r = self.http.post(
                self.settings.eid_token_url,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.redirect_uri(),
                    "code_verifier": verifier,
                },
                auth=auth,
                headers={"accept": "application/json"},
                timeout=15,
            )
        except httpx.HTTPError as exc:
            raise OidcError("token endpoint unreachable") from exc
        if r.status_code != 200:
            raise OidcError(f"token endpoint answered {r.status_code}")
        try:
            token = r.json().get("id_token")
        except ValueError as exc:
            raise OidcError("token endpoint sent no JSON") from exc
        if not isinstance(token, str) or token.count(".") != 2 or len(token) > 16000:
            raise OidcError("no ID token")
        return token

    def _keys(self, *, refresh: bool = False) -> dict[str, Any]:
        if refresh or not self._jwks or time.monotonic() - self._jwks_at > JWKS_TTL:
            try:
                r = self.http.get(self.settings.eid_jwks_url, timeout=15)
                r.raise_for_status()
                keys = r.json().get("keys", [])
            except (httpx.HTTPError, ValueError) as exc:
                raise OidcError("JWKS unavailable") from exc
            self._jwks = {str(k.get("kid", "")): k for k in keys if isinstance(k, dict)}
            self._jwks_at = time.monotonic()
        return self._jwks

    def _key_for(self, kid: str) -> dict[str, Any]:
        keys = self._keys()
        if kid not in keys:
            keys = self._keys(refresh=True)  # provider rotated its keys
        if kid in keys:
            return dict(keys[kid])
        if not kid and len(keys) == 1:
            return dict(next(iter(keys.values())))
        raise OidcError("unknown signing key")

    def verify(self, token: str, *, nonce: str, now: float | None = None) -> dict[str, Any]:
        try:
            head_b64, body_b64, sig_b64 = token.split(".")
            header = json.loads(b64url_decode(head_b64))
            claims: dict[str, Any] = json.loads(b64url_decode(body_b64))
            signature = b64url_decode(sig_b64)
        except (ValueError, json.JSONDecodeError) as exc:
            raise OidcError("malformed ID token") from exc
        alg = str(header.get("alg", ""))
        if alg not in self.settings.eid_algorithms:
            raise OidcError(f"algorithm {alg!r} not accepted")
        jwk = self._key_for(str(header.get("kid", "")))
        if jwk.get("use", "sig") != "sig":
            raise OidcError("key is not for signatures")
        _verify_signature(alg, public_key(jwk), f"{head_b64}.{body_b64}".encode(), signature)

        now = time.time() if now is None else now
        client = self.settings.eid_client_id
        aud = claims.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if claims.get("iss") != self.settings.eid_issuer:
            raise OidcError("wrong issuer")
        if client not in audiences or (len(audiences) > 1 and claims.get("azp") != client):
            raise OidcError("wrong audience")
        if not isinstance(claims.get("exp"), int | float) or claims["exp"] + LEEWAY < now:
            raise OidcError("expired")
        if isinstance(claims.get("iat"), int | float) and claims["iat"] - LEEWAY > now:
            raise OidcError("issued in the future")
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OidcError("wrong nonce")
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise OidcError("no subject")
        return claims
