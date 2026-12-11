"""Resolución y clasificación de destinos de red.

Todo lo que la CLI resuelve pasa por aquí: se resuelve UNA vez, se sigue la cadena CNAME
completa (para detectar proveedores) y se clasifica cada IP. Las IP no globales se
rechazan salvo en modo laboratorio, que se decide en otro lado con evidencia de Docker.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field

import dns.exception
import dns.name
import dns.rdatatype
import dns.resolver
import tldextract

# Sin descargar la lista de sufijos en tiempo de ejecución: usa la copia del paquete.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

IP = ipaddress.IPv4Address | ipaddress.IPv6Address


def normalizar_host(host: str) -> str:
    """Minúsculas, sin punto final, IDNA a ASCII. Rechaza esquemas, rutas y puertos."""
    h = host.strip().lower().rstrip('.')
    if not h or any(c in h for c in '/:@ ?#') and not _es_ip(h):
        raise ValueError(f'host inválido (sin esquema, ruta ni puerto): {host!r}')
    if _es_ip(h):
        return str(ipaddress.ip_address(h.strip('[]')))
    try:
        return h.encode('idna').decode('ascii')
    except UnicodeError as e:
        raise ValueError(f'host inválido: {host!r}') from e


def _es_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h.strip('[]'))
        return True
    except ValueError:
        return False


def dominio_registrable(host: str) -> str:
    """ejemplo.com.co para www.tienda.ejemplo.com.co. Para una IP devuelve la IP."""
    if _es_ip(host):
        return host
    r = _EXTRACT(host)
    if r.top_domain_under_public_suffix:
        return r.top_domain_under_public_suffix
    # TLD fuera de la lista pública (.test, .lab, .internal): los dos últimos rótulos.
    partes = host.split('.')
    return '.'.join(partes[-2:]) if len(partes) >= 2 else host


def ip_global(ip: IP) -> bool:
    """True solo para IP enrutables en internet (excluye privadas, loopback, CGNAT,
    link-local, multicast, reservadas, documentación y mapeos IPv4 en IPv6)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip_global(ip.ipv4_mapped)
    return ip.is_global and not ip.is_multicast


@dataclass
class Resolucion:
    host: str
    cadena_cname: list[str] = field(default_factory=list)
    ips: list[IP] = field(default_factory=list)
    error: str | None = None


Resolver = Callable[[str], Resolucion]


def resolver_dns(
    host: str, servidores: list[str] | None = None, max_saltos: int = 10
) -> Resolucion:
    """Resuelve A/AAAA siguiendo CNAME a mano, para registrar cada salto."""
    r = dns.resolver.Resolver(configure=servidores is None)
    if servidores:
        r.nameservers = servidores
    r.lifetime = 5.0
    res = Resolucion(host=host)
    actual = host
    for _ in range(max_saltos):
        try:
            ans = r.resolve(actual, 'CNAME', raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout) as e:
            res.error = f'{type(e).__name__} en {actual}'
            return res
        if ans.rrset is None:
            break
        actual = str(ans.rrset[0].target).rstrip('.').lower()
        res.cadena_cname.append(actual)
    else:
        res.error = 'cadena CNAME demasiado larga'
        return res
    for tipo in ('A', 'AAAA'):
        try:
            ans = r.resolve(actual, tipo, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
        if ans.rrset is not None:
            res.ips.extend(ipaddress.ip_address(x.address) for x in ans.rrset)
    if not res.ips and res.error is None:
        res.error = 'sin registros A/AAAA'
    return res


def consultar_txt(nombre: str, servidores: list[str] | None = None) -> list[str]:
    r = dns.resolver.Resolver(configure=servidores is None)
    if servidores:
        r.nameservers = servidores
    r.lifetime = 5.0
    try:
        ans = r.resolve(nombre, 'TXT', raise_on_no_answer=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    if ans.rrset is None:
        return []
    return [b''.join(x.strings).decode('utf-8', 'replace') for x in ans.rrset]
