"""Sello de tiempo RFC 3161 (extra opcional `tsa`). La huella sellada es
SHA-256(head_hash en bytes crudos): con OpenSSL se verifica con `-data head_hash.bin`."""

from __future__ import annotations

import httpx
from rfc3161_client import (
    HashAlgorithm,
    PKIStatus,
    TimestampRequestBuilder,
    decode_timestamp_response,
)


def sellar(url: str, datos: bytes, timeout: float = 20.0) -> bytes:
    req = (
        TimestampRequestBuilder()
        .data(datos)
        .hash_algorithm(HashAlgorithm.SHA256)
        .nonce(nonce=True)
        .cert_request(cert_request=True)
        .build()
    )
    r = httpx.post(
        url,
        content=req.as_bytes(),
        headers={'Content-Type': 'application/timestamp-query'},
        timeout=timeout,
        trust_env=False,
    )
    r.raise_for_status()
    resp = decode_timestamp_response(r.content)
    if resp.status != PKIStatus.GRANTED and resp.status != PKIStatus.GRANTED_WITH_MODS:
        raise RuntimeError(f'TSA rechazó la petición: {resp.status_string}')
    return r.content
