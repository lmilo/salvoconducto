"""HTTP con IP fijada: conecta a la IP ya resuelta y validada, con Host y SNI del nombre.
Nunca sigue redirecciones ni lee proxies del entorno (trust_env=False): la decisión de a
dónde ir es del guardián, no de httpx."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

import httpx

AGENTE = 'salvoconducto/0.1 (+https://github.com/lmilo/salvoconducto)'


@dataclass
class Respuesta:
    estado: int
    cabeceras: dict[str, str] = field(default_factory=dict)
    cuerpo: bytes = b''
    redireccion: str | None = None
    tls_version: str | None = None


def obtener(
    host: str,
    ip: str,
    ruta: str = '/',
    esquema: str = 'https',
    puerto: int | None = None,
    max_bytes: int = 64 * 1024,
    timeout: float = 10.0,
    verificar_tls: bool = True,
) -> Respuesta:
    if not ruta.startswith('/'):
        raise ValueError('la ruta debe empezar por /')
    dir_ip = f'[{ip}]' if isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address) else ip
    p = f':{puerto}' if puerto else ''
    url = f'{esquema}://{dir_ip}{p}{ruta}'
    ext = {'sni_hostname': host} if esquema == 'https' else {}
    with (
        httpx.Client(
            follow_redirects=False, trust_env=False, timeout=timeout, verify=verificar_tls
        ) as c,
        c.stream('GET', url, headers={'Host': host, 'User-Agent': AGENTE}, extensions=ext) as r,
    ):
        cuerpo = b''
        for trozo in r.iter_bytes():
            cuerpo += trozo
            if len(cuerpo) >= max_bytes:
                cuerpo = cuerpo[:max_bytes]
                break
        return Respuesta(
            estado=r.status_code,
            cabeceras={k.lower(): v for k, v in r.headers.items()},
            cuerpo=cuerpo,
            redireccion=r.headers.get('location') if r.is_redirect else None,
        )
