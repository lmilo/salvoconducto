"""Motor pasivo: la ÚNICA lista de fuentes permitidas antes de la firma (PLAN §2.1).

Agregar una fuente exige un PR con su justificación legal y su prueba; ningún flag ni
YAML amplía esta lista. Hay dos clases de fuentes:

- Terceros (DNS público, RDAP, CT, Wayback CDX, rangos de proveedores, Shodan, Web
  Risk): no generan tráfico al objetivo. Solo se habla con los hosts de `TERCEROS`.
- Visitante (security.txt, una GET a la portada, un handshake TLS): lo mismo que recibe
  cualquier visitante, con un presupuesto fijo por host, solo apex y `www`, IP fijada,
  sin recorrer rutas y con redirecciones acotadas al mismo dominio registrable.
"""

from __future__ import annotations

import json
import os
import re
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
import httpx

from salvoconducto import http_fijo, red
from salvoconducto.bitacora import Bitacora
from salvoconducto.catalogo import Catalogo

# Hosts de terceros con los que el motor pasivo puede hablar. Nada más.
TERCEROS = {
    'rdap.org',
    'crt.sh',
    'api.certspotter.com',
    'web.archive.org',
    'api.shodan.io',
    'webrisk.googleapis.com',
}

RESOLVEDORES_PUBLICOS = ['1.1.1.1', '8.8.8.8']

# Presupuesto por host del objetivo (solo apex y www): peticiones máximas por fuente.
PRESUPUESTO = {'security_txt': 1, 'portada': 3, 'tls': 1}

# DKIM: solo el selector que DOCUMENTA el proveedor del MX. Probar una lista de
# selectores comunes es enumerar y va después de la firma (investigación, §B).
DKIM_DOCUMENTADO = {
    'google-workspace': ['google'],  # https://support.google.com/a/answer/174124
    'microsoft-365': [
        'selector1',
        'selector2',
    ],  # learn.microsoft.com, email-authentication-dkim-configure
}
MX_PROVEEDOR = {
    'google-workspace': ('google.com', 'googlemail.com'),
    'microsoft-365': ('mail.protection.outlook.com',),
}

_CIDR = re.compile(
    r'(?<![\w:.])((?:\d{1,3}\.){3}\d{1,3}/\d{1,2}|[0-9a-fA-F:]{2,39}:[0-9a-fA-F:]*/\d{1,3})(?![\w:.])'
)


class PresupuestoAgotado(RuntimeError):
    pass


@dataclass
class Observacion:
    id: str
    titulo: str
    severidad: str  # info | baja | media | alta | critica
    fuente: str
    evidencia: str
    aviso_gratuito: bool = False  # crítico: se avisa gratis, antes y aparte de cualquier oferta


@dataclass
class Prospecto:
    dominio: str
    inicio: str
    fuentes: dict[str, object] = field(default_factory=dict)
    errores: dict[str, str] = field(default_factory=dict)
    proveedores: dict[str, list[str]] = field(default_factory=dict)
    observaciones: list[Observacion] = field(default_factory=list)


class Motor:
    def __init__(
        self,
        dominio: str,
        cat: Catalogo,
        bitacora: Bitacora | None = None,
        resolver: red.Resolver | None = None,
        es_publica: Callable[[red.IP], bool] = red.ip_global,
        cache: Path | None = None,
        claves: dict[str, str] | None = None,
    ):
        self.dominio = red.dominio_registrable(red.normalizar_host(dominio))
        self.cat = cat
        self.bit = bitacora
        self.resolver = resolver or (
            lambda h: red.resolver_dns(h, servidores=RESOLVEDORES_PUBLICOS)
        )
        self.es_publica = es_publica
        self.cache = (
            cache
            or Path(os.environ.get('XDG_CACHE_HOME') or Path.home() / '.cache') / 'salvoconducto'
        )
        self.claves = claves or {}
        self.gastado: dict[tuple[str, str], int] = {}
        self.p = Prospecto(
            dominio=self.dominio, inicio=datetime.now(UTC).isoformat(timespec='seconds')
        )

    # ------------------------------------------------------------ plumbing

    def _anotar(self, fuente: str, objetivo: str, nota: str = '') -> None:
        if self.bit:
            self.bit.anotar('pasivo', tecnica=f'pasivo.{fuente}', objetivo=objetivo, nota=nota)

    def _gastar(self, fuente: str, host: str) -> None:
        k = (fuente, host)
        if self.gastado.get(k, 0) >= PRESUPUESTO[fuente]:
            raise PresupuestoAgotado(f'{fuente} ya usó su presupuesto en {host}')
        self.gastado[k] = self.gastado.get(k, 0) + 1

    def _tercero(
        self, url: str, params: dict | None = None, headers: dict | None = None, timeout: float = 30
    ) -> httpx.Response:
        host = urlsplit(url).hostname or ''
        if host not in TERCEROS:
            raise PermissionError(f'{host} no es una fuente pasiva permitida')
        r = httpx.get(
            url,
            params=params,
            headers={'User-Agent': http_fijo.AGENTE, **(headers or {})},
            timeout=timeout,
            follow_redirects=True,
            trust_env=False,
        )
        self._anotar('tercero', host, f'GET {urlsplit(url).path}')
        return r

    def _ip_visitante(self, host: str) -> str | None:
        r = self.resolver(host)
        if r.error or not r.ips:
            return None
        if any(not self.es_publica(ip) for ip in r.ips):
            self.p.errores[f'ip:{host}'] = 'resuelve a IP no global: no se contacta'
            return None
        return str(sorted(r.ips, key=lambda i: (i.version, int(i)))[0])

    def _correr(self, nombre: str, fn: Callable[[], object]) -> None:
        try:
            self.p.fuentes[nombre] = fn()
        except Exception as e:  # noqa: BLE001 - una fuente caída no tumba el prospecto
            self.p.errores[nombre] = f'{type(e).__name__}: {str(e)[:200]}'

    # ------------------------------------------------------------ fuentes de terceros

    def dns_publico(self) -> dict:
        # Resolvedores públicos explícitos: el del sistema puede ser un stub que no
        # entrega DS (falso «sin DNSSEC») o un DNS corporativo con respuestas internas.
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = RESOLVEDORES_PUBLICOS
        r.lifetime = 5.0
        out: dict[str, list[str]] = {}
        consultas = [
            (self.dominio, t) for t in ('A', 'AAAA', 'MX', 'TXT', 'CAA', 'NS', 'SOA', 'DS')
        ]
        consultas += [
            (f'www.{self.dominio}', 'CNAME'),
            (f'www.{self.dominio}', 'A'),
            (f'_dmarc.{self.dominio}', 'TXT'),
            (f'_mta-sts.{self.dominio}', 'TXT'),
            (f'_smtp._tls.{self.dominio}', 'TXT'),
        ]
        for nombre, tipo in consultas:
            out[f'{nombre} {tipo}'] = self._q(r, nombre, tipo)
        mx = ' '.join(out.get(f'{self.dominio} MX', [])).lower()
        for prov, sufijos in MX_PROVEEDOR.items():
            if any(s in mx for s in sufijos):
                for sel in DKIM_DOCUMENTADO[prov]:
                    n = f'{sel}._domainkey.{self.dominio}'
                    out[f'{n} TXT'] = self._q(r, n, 'TXT')
                    out[f'{n} CNAME'] = self._q(r, n, 'CNAME')
        self._anotar('dns_publico', self.dominio, f'{len(consultas)} consultas')
        return out

    @staticmethod
    def _q(r: dns.resolver.Resolver, nombre: str, tipo: str) -> list[str]:
        try:
            ans = r.resolve(nombre, tipo, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            return []
        return [x.to_text() for x in ans.rrset] if ans.rrset is not None else []

    def rdap(self) -> dict:
        r = self._tercero(f'https://rdap.org/domain/{self.dominio}')
        if r.status_code != 200:
            return {'estado': r.status_code}
        d = r.json()
        eventos = {e.get('eventAction'): e.get('eventDate') for e in d.get('events', [])}
        registrador = None
        for ent in d.get('entities', []):
            if 'registrar' in ent.get('roles', []):
                vcard = (ent.get('vcardArray') or [None, []])[1]
                registrador = next((x[3] for x in vcard if x and x[0] == 'fn'), None)
        return {
            'estado': d.get('status', []),
            'eventos': eventos,
            'ns': [n.get('ldhName', '').lower() for n in d.get('nameservers', [])],
            'registrador': registrador,
        }

    def ct(self) -> dict:
        """Subdominios por Certificate Transparency: crt.sh y, de respaldo, Cert Spotter."""
        nombres: set[str] = set()
        fuente = 'crt.sh'
        try:
            r = self._tercero(
                'https://crt.sh/', params={'q': f'%.{self.dominio}', 'output': 'json'}, timeout=60
            )
            r.raise_for_status()
            for c in r.json():
                nombres.update(c.get('name_value', '').lower().split('\n'))
        except (httpx.HTTPError, ValueError):
            fuente = 'certspotter'
            h = (
                {'Authorization': f'Bearer {self.claves["certspotter"]}'}
                if self.claves.get('certspotter')
                else {}
            )
            r = self._tercero(
                'https://api.certspotter.com/v1/issuances',
                params={
                    'domain': self.dominio,
                    'include_subdomains': 'true',
                    'expand': 'dns_names',
                },
                headers=h,
            )
            r.raise_for_status()
            for c in r.json():
                nombres.update(n.lower() for n in c.get('dns_names', []))
        sub = sorted({n.lstrip('*.') for n in nombres if n.rstrip('.').endswith(self.dominio)})
        return {'fuente': fuente, 'nombres': sub[:1000], 'total': len(sub)}

    def colgantes(self, nombres: list[str], maximo: int = 200) -> list[dict]:
        """CNAME colgantes entre los nombres YA públicos en CT. Solo DNS público: se
        resuelven nombres conocidos, no se adivinan; no se contacta al servicio destino."""
        from salvoconducto.observaciones import SUFIJOS_TAKEOVER

        out = []
        for n in nombres[:maximo]:
            if '*' in n or n == self.dominio:
                continue
            r = self.resolver(n)
            if r.cadena_cname and r.error and 'NXDOMAIN' in r.error:
                destino = r.cadena_cname[-1]
                if any(destino.endswith(s) or s in destino for s in SUFIJOS_TAKEOVER):
                    out.append({'nombre': n, 'destino': destino})
        self._anotar(
            'dns_publico', self.dominio, f'resolución de {min(len(nombres), maximo)} nombres de CT'
        )
        return out

    def wayback(self) -> dict:
        r = self._tercero(
            'https://web.archive.org/cdx/search/cdx',
            params={
                'url': self.dominio,
                'matchType': 'domain',
                'output': 'json',
                'fl': 'original,timestamp,statuscode',
                'collapse': 'urlkey',
                'limit': '2000',
            },
            timeout=60,
        )
        if r.status_code != 200 or not r.text.strip():
            return {'urls': 0, 'sensibles': []}
        filas = r.json()[1:]
        sens = re.compile(
            r'(\.env|\.git/|\.sql|\.bak|\.zip|wp-config|phpinfo|/backup|\.log)(\?|$)', re.I
        )
        return {
            'urls': len(filas),
            'sensibles': sorted({f[0] for f in filas if sens.search(f[0])})[:50],
        }

    def shodan(self, ips: list[str]) -> dict:
        k = self.claves.get('shodan')
        if not k:
            return {'omitido': 'sin SHODAN_API_KEY (plan Freelancer o superior para uso comercial)'}
        out = {}
        for ip in ips[:10]:
            r = self._tercero(
                f'https://api.shodan.io/shodan/host/{ip}', params={'key': k, 'minify': 'true'}
            )
            if r.status_code == 200:
                d = r.json()
                out[ip] = {'puertos': d.get('ports', []), 'vulns': sorted(d.get('vulns', []))[:50]}
            time.sleep(1)
        return {'atribucion': 'Datos: Shodan (shodan.io)', 'hosts': out}

    def web_risk(self) -> dict:
        k = self.claves.get('webrisk')
        if not k:
            return {'omitido': 'sin WEBRISK_API_KEY'}
        r = self._tercero(
            'https://webrisk.googleapis.com/v1/uris:search',
            params=[
                ('uri', f'https://{self.dominio}/'),
                ('key', k),
                *[
                    ('threatTypes', t)
                    for t in ('MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE')
                ],
            ],
        )
        return r.json() if r.status_code == 200 else {'estado': r.status_code}

    def rangos(self) -> dict[str, list[str]]:
        """Rangos IP publicados por los proveedores (JSON/CSV/texto oficiales), con caché de 7 días.
        Las URL salen del catálogo de proveedores (revisado en PR), no de entrada del usuario.
        Se extraen CIDR por patrón para no mantener un parser por formato."""
        out: dict[str, list[str]] = {}
        carpeta = self.cache / 'rangos'
        carpeta.mkdir(parents=True, exist_ok=True)
        for pid, p in self.cat.proveedores.items():
            cidrs: set[str] = set()
            for i, url in enumerate(p.deteccion.rangos_url):
                f = carpeta / f'{pid}-{i}.txt'
                if not f.exists() or time.time() - f.stat().st_mtime > 7 * 86400:
                    try:
                        r = httpx.get(
                            url,
                            timeout=30,
                            follow_redirects=True,
                            trust_env=False,
                            headers={'User-Agent': http_fijo.AGENTE},
                        )
                        r.raise_for_status()
                        f.write_text(r.text, encoding='utf-8')
                    except httpx.HTTPError:
                        continue
                cidrs.update(_CIDR.findall(f.read_text(encoding='utf-8')))
            if cidrs:
                out[pid] = sorted(cidrs)
        return out

    # ------------------------------------------------------------ fuentes de visitante

    def hosts_visitante(self) -> list[str]:
        hosts = [self.dominio]
        if self.resolver(f'www.{self.dominio}').ips:
            hosts.append(f'www.{self.dominio}')
        return hosts

    def security_txt(self, host: str) -> dict:
        ip = self._ip_visitante(host)
        if ip is None:
            return {'estado': 'sin IP global'}
        self._gastar('security_txt', host)
        r = http_fijo.obtener(host, ip, '/.well-known/security.txt', max_bytes=32 * 1024)
        self._anotar('security_txt', host, f'GET /.well-known/security.txt -> {r.estado}')
        if r.estado != 200 or 'text/plain' not in r.cabeceras.get('content-type', ''):
            return {'estado': r.estado}
        campos: dict[str, list[str]] = {}
        for linea in r.cuerpo.decode('utf-8', 'replace').splitlines():
            if ':' in linea and not linea.startswith('#'):
                k, v = linea.split(':', 1)
                campos.setdefault(k.strip().lower(), []).append(v.strip())
        return {'estado': 200, 'campos': campos}

    def portada(self, host: str) -> dict:
        ip = self._ip_visitante(host)
        if ip is None:
            return {'estado': 'sin IP global'}
        saltos = []
        actual_host, ruta, esquema = host, '/', 'https'
        for _ in range(PRESUPUESTO['portada']):
            self._gastar('portada', host)
            r = http_fijo.obtener(actual_host, ip, ruta, esquema=esquema, max_bytes=256 * 1024)
            self._anotar(
                'portada', actual_host, f'GET {esquema}://{actual_host}{ruta} -> {r.estado}'
            )
            saltos.append(
                {
                    'url': f'{esquema}://{actual_host}{ruta}',
                    'estado': r.estado,
                    'cabeceras': r.cabeceras,
                }
            )
            if not r.redireccion:
                break
            dest = urlsplit(
                r.redireccion
                if '://' in r.redireccion
                else f'{esquema}://{actual_host}{r.redireccion}'
            )
            nuevo = (dest.hostname or '').lower()
            # Solo se sigue dentro del mismo dominio registrable y sin recorrer rutas.
            if red.dominio_registrable(nuevo) != self.dominio or (dest.path or '/') not in (
                '/',
                '',
            ):
                saltos[-1]['no_seguida'] = r.redireccion
                break
            if nuevo != actual_host:
                ip = self._ip_visitante(nuevo)
                if ip is None:
                    break
            actual_host, ruta, esquema = nuevo, '/', dest.scheme or 'https'
        return {'saltos': saltos}

    def tls(self, host: str) -> dict:
        ip = self._ip_visitante(host)
        if ip is None:
            return {'estado': 'sin IP global'}
        self._gastar('tls', host)
        ctx = ssl.create_default_context()
        try:
            with (
                socket.create_connection((ip, 443), timeout=10) as s,
                ctx.wrap_socket(s, server_hostname=host) as t,
            ):
                cert = t.getpeercert()
                out = {
                    'version': t.version(),
                    'cifrado': t.cipher()[0] if t.cipher() else None,
                    'vence': cert.get('notAfter'),
                    'emisor': dict(x[0] for x in cert.get('issuer', [])).get('organizationName'),
                    'san': [v for k, v in cert.get('subjectAltName', []) if k == 'DNS'][:50],
                    'valido': True,
                }
        except ssl.SSLCertVerificationError as e:
            out = {'valido': False, 'error': e.verify_message}
        self._anotar('tls', host, 'handshake TLS 443')
        return out

    # ------------------------------------------------------------ orquestación

    def correr(self, terceros_lentos: bool = True) -> Prospecto:
        self._correr('dns', self.dns_publico)
        self._correr('rdap', self.rdap)
        if terceros_lentos:
            self._correr('ct', self.ct)
            nombres = (self.p.fuentes.get('ct') or {}).get('nombres', [])
            self._correr('colgantes', lambda: self.colgantes(nombres))
            self._correr('wayback', self.wayback)
        rangos: dict[str, list[str]] = {}
        try:
            rangos = self.rangos()
        except Exception as e:  # noqa: BLE001
            self.p.errores['rangos'] = str(e)
        visit: dict[str, dict] = {}
        ips: list[str] = []
        for h in self.hosts_visitante():
            res = self.resolver(h)
            ips += [str(i) for i in res.ips]
            provs = self.cat.detectar_proveedores(res.cadena_cname, res.ips, rangos_extra=rangos)
            v: dict[str, object] = {'cname': res.cadena_cname, 'ips': [str(i) for i in res.ips]}
            for nombre, fn in (
                ('security_txt', self.security_txt),
                ('portada', self.portada),
                ('tls', self.tls),
            ):
                try:
                    v[nombre] = fn(h)
                except Exception as e:  # noqa: BLE001
                    v[nombre] = {'error': f'{type(e).__name__}: {str(e)[:200]}'}
            cab = (
                (v.get('portada') or {}).get('saltos', [{}])[-1].get('cabeceras', {})
                if isinstance(v.get('portada'), dict)
                else {}
            )
            provs.update(self.cat.detectar_proveedores([], [], cabeceras=cab))
            for pid, ev in provs.items():
                self.p.proveedores.setdefault(pid, []).extend(f'{h}: {x}' for x in ev)
            visit[h] = v
        self.p.fuentes['visitante'] = visit
        self._correr('shodan', lambda: self.shodan(sorted(set(ips))))
        self._correr('web_risk', self.web_risk)
        from salvoconducto.observaciones import analizar

        self.p.observaciones = analizar(self.p)
        return self.p


def guardar(p: Prospecto, destino: Path) -> None:
    destino.write_text(
        json.dumps(p, default=lambda o: o.__dict__, ensure_ascii=False, indent=2), encoding='utf-8'
    )
