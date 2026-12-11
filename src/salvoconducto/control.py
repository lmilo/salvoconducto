"""Prueba técnica de control: el cliente publica un token atado al hash de la
autorización, por DNS TXT (cubre el dominio registrable) o en /.well-known/ (cubre solo
ese host). Se revalida antes de cada corrida activa."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from salvoconducto import http_fijo, red
from salvoconducto.autorizacion import hash_canonico
from salvoconducto.models import Autorizacion

PREFIJO_DNS = '_salvoconducto.'
CLAVE_TXT = 'salvoconducto-verificacion='
WELL_KNOWN = '/.well-known/salvoconducto.txt'


class EstadoControl(BaseModel):
    auth_id: str
    hash: str
    nonce: str
    verificaciones: dict[str, str] = Field(
        default_factory=dict
    )  # host -> 'dns:<dominio>' | 'well-known'
    verificado_en: datetime | None = None


def token(e: EstadoControl) -> str:
    return f'sc1-{e.auth_id}-{e.hash[:16]}-{e.nonce}'


def nuevo_estado(a: Autorizacion) -> EstadoControl:
    return EstadoControl(auth_id=a.id, hash=hash_canonico(a), nonce=secrets.token_hex(8))


def cargar(path: Path) -> EstadoControl | None:
    if not path.exists():
        return None
    return EstadoControl.model_validate(yaml.safe_load(path.read_text(encoding='utf-8')))


def guardar(e: EstadoControl, path: Path) -> None:
    path.write_text(yaml.safe_dump(e.model_dump(mode='json'), allow_unicode=True), encoding='utf-8')


def instrucciones(a: Autorizacion, e: EstadoControl) -> list[str]:
    t = token(e)
    dominios = sorted({red.dominio_registrable(x.host) for x in a.alcance.incluidos})
    out = ['Publica UNA de estas dos pruebas (la de DNS cubre todos los hosts de ese dominio):']
    for d in dominios:
        out.append(f'  DNS TXT  {PREFIJO_DNS}{d}  "{CLAVE_TXT}{t}"')
    for x in a.alcance.incluidos:
        out.append(f'  Archivo  https://{x.host}{WELL_KNOWN}  con el contenido: {t}')
    return out


ConsultaTXT = Callable[[str], list[str]]
ConsultaWeb = Callable[[str], str | None]  # host -> cuerpo de well-known o None


def _web_por_defecto(host: str) -> str | None:
    r = red.resolver_dns(host)
    ips = [ip for ip in r.ips if red.ip_global(ip)]
    if not ips:
        return None
    try:
        resp = http_fijo.obtener(host, str(ips[0]), WELL_KNOWN, max_bytes=1024)
    except Exception:  # noqa: BLE001 - cualquier fallo de red = no verificado
        return None
    return resp.cuerpo.decode('utf-8', 'replace') if resp.estado == 200 else None


def verificar(
    a: Autorizacion,
    e: EstadoControl,
    txt: ConsultaTXT = red.consultar_txt,
    web: ConsultaWeb = _web_por_defecto,
    ahora: datetime | None = None,
) -> tuple[bool, dict[str, str], list[str]]:
    """Devuelve (todo_cubierto, host->método, problemas). Falla si el hash del YAML actual
    ya no es el del token emitido: alguien cambió la autorización."""
    problemas: list[str] = []
    if hash_canonico(a) != e.hash:
        return (
            False,
            {},
            [
                'la autorización cambió desde que se emitió el token: emite uno nuevo y que el cliente lo publique'
            ],
        )
    t = token(e)
    cubiertos: dict[str, str] = {}
    dns_ok: dict[str, bool] = {}
    for x in a.alcance.incluidos:
        d = red.dominio_registrable(x.host)
        if d not in dns_ok:
            dns_ok[d] = any(v.strip() == CLAVE_TXT + t for v in txt(PREFIJO_DNS + d))
        if dns_ok[d]:
            cubiertos[x.host] = f'dns:{d}'
            continue
        cuerpo = web(x.host)
        if cuerpo is not None and cuerpo.strip() == t:
            cubiertos[x.host] = 'well-known'
        else:
            problemas.append(f'{x.host}: no encontré el token ni en DNS ni en {WELL_KNOWN}')
    if not problemas:
        e.verificaciones = cubiertos
        e.verificado_en = ahora or datetime.now(UTC)
    return not problemas, cubiertos, problemas
