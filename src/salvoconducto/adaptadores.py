"""Adaptadores de herramientas: cada técnica del catálogo se ejecuta con una herramienta
en una imagen fijada, con argumentos que arma ESTE código (nunca el agente) y con el
ritmo del plan inyectado. Todas corren detrás de la compuerta (salvo los analizadores
`offline`, que corren con `--network none` sobre lo que ya se descargó).

Un adaptador devuelve hallazgos (`parsear`) y/o superficie (`superficie`: URLs,
tecnologías, puertos), que alimentan el reporte y la cobertura.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from salvoconducto.compuerta import PROXY
from salvoconducto.enmascarar import enmascarar
from salvoconducto.hallazgos import Hallazgo, RefEvidencia, severidad_de


@dataclass(frozen=True)
class Ctx:
    host: str
    ip: str
    puerto: int
    puertos: list[int]
    esquema: str
    rps: float
    extra: dict[str, str] = field(default_factory=dict)  # p. ej. spec de OpenAPI

    @property
    def url(self) -> str:
        return f'{self.esquema}://{self.host}:{self.puerto}'

    @property
    def rl(self) -> str:
        return str(max(1, int(self.rps)))

    @classmethod
    def offline(cls) -> Ctx:
        return cls('', '', 0, [], '', 1)


@dataclass
class Salida:
    codigo: int
    stdout: str
    stderr: str
    archivos: dict[str, bytes]
    error: str | None = None
    argv: list[str] = field(default_factory=list)
    piezas: list[RefEvidencia] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def parcial(self) -> bool:
        """La detuvo el vigilante: lo que alcanzó a escribir vale, pero la corrida no cuenta
        como completa (su control queda «no verificado»)."""
        return self.codigo == -9


@dataclass(frozen=True)
class Adaptador:
    tecnica: str
    herramienta: str
    imagen: str
    argv: Callable[[Ctx], list[str]]
    parsear: Callable[[Salida, Ctx], list[Hallazgo]] | None = None
    superficie: Callable[[Salida, Ctx], dict] | None = None
    directo: bool = False  # TCP directo (UID 3000), nunca en IP compartida
    offline: bool = False  # --network none, entrada en /salvo/in
    por_host: bool = False  # una corrida por host (con todos sus puertos), no por puerto
    solo_tls: bool = False
    preparar: Callable[[dict[str, Salida], object], None] | None = None
    exito: Callable[[Salida], str | None] | None = None  # None = ok; texto = error
    docker_extra: tuple[str, ...] = ()
    inactividad: int | None = 300  # s sin tráfico por el proxy antes de detenerla
    dir_salida: str = '/salvo/out'  # dónde ve la herramienta la carpeta de trabajo (tmpfs del host)
    timeout: int = 1800


def esquema_de(puerto: int) -> str:
    return 'https' if puerto in (443, 8443) else 'http'


def jsonl(texto: str) -> list[dict]:
    out = []
    for linea in texto.splitlines():
        linea = linea.strip()
        if linea.startswith('{'):
            try:
                out.append(json.loads(linea))
            except json.JSONDecodeError:
                continue
    return out


# ---------------------------------------------------------------- httpx (M2)


def _httpx_superficie(s: Salida, ctx: Ctx) -> dict:
    filas = jsonl(s.stdout)
    return {
        'tecnologias': sorted({t for f in filas for t in f.get('tech') or []}),
        'servidor': next((f.get('webserver') for f in filas if f.get('webserver')), None),
        'titulo': next((f.get('title') for f in filas if f.get('title')), None),
        'estado': next((f.get('status_code') for f in filas if f.get('status_code')), None),
    }


HTTPX = Adaptador(
    tecnica='descubrimiento.tecnologias',
    herramienta='httpx',
    imagen='salvoconducto/httpx:1.13.1',
    argv=lambda c: [
        '-u',
        c.url,
        '-http-proxy',
        PROXY,
        '-json',
        '-sc',
        '-title',
        '-server',
        '-td',
        '-ip',
        '-rl',
        c.rl,
        '-t',
        '1',
        '-timeout',
        '10',
        '-nfs',
    ],  # fmt: skip
    superficie=_httpx_superficie,
)


def _linea_json(texto: str) -> dict | list | None:
    try:
        return json.loads(texto)
    except (json.JSONDecodeError, TypeError):
        return None


def _sin_html(texto: str | None) -> str:
    return html.unescape(re.sub(r'<[^>]+>', ' ', texto or '')).strip()


def _cwe(v) -> list[str]:
    vals = v if isinstance(v, list) else [v]
    out = []
    for x in vals:
        if x in (None, '', -1, '-1', 0, '0'):
            continue
        x = str(x).upper()
        out.append(x if x.startswith('CWE-') else f'CWE-{x}')
    return out


# Rutas cuyo solo acceso ya es un problema probable: el agente las revisa.
RUTA_SENSIBLE = re.compile(
    r'(/\.git(/|$)|/\.env|/\.svn|/\.ds_store|\.bak$|\.old$|\.orig$|\.swp$|~$|\.sql$|\.zip$|'
    r'\.tar(\.gz)?$|\.ini$|/config(/|$)|/database(/|$)|/backup|/dump$|/ftp(/|$)|/metrics$|/actuator|/server-status|/phpinfo|'
    r'/swagger|/api-docs|/openapi|/graphql$|/debug|/logs?(/|$)|/admin|/console)',
    re.IGNORECASE,
)


def hallazgos_de_rutas(urls: list[str], fuente: str) -> list[Hallazgo]:
    out = []
    for u in sorted(set(urls)):
        camino = re.sub(r'^[a-z]+://[^/]+', '', u).split('?', 1)[0]
        if not RUTA_SENSIBLE.search(camino):
            continue
        out.append(
            Hallazgo(
                tecnica='descubrimiento.rutas',
                herramienta=fuente,
                regla='ruta-sensible',
                host=re.sub(r'^[a-z]+://([^/:]+).*$', r'\1', u),
                url=u,
                titulo=f'Ruta potencialmente sensible accesible: {camino}',
                descripcion='La ruta respondió y su nombre sugiere contenido que no debería ser '
                'público (respaldo, listado, métricas, logs, panel o documentación interna). '
                'Revisar a mano qué expone.',
                severidad_herramienta='baja',
            )
        )
    return out


# ---------------------------------------------------------------- katana (rastreo)

EXT_ESTATICAS = 'png,jpg,jpeg,gif,svg,ico,webp,woff,woff2,ttf,eot,css,mp4,mp3'


def _katana_argv(c: Ctx) -> list[str]:
    return [
        '-u', c.url, '-proxy', PROXY, '-rl', c.rl, '-c', '1', '-p', '1', '-d', '3',
        '-jc', '-fs', 'fqdn', '-iqp', '-ct', '10m', '-timeout', '10', '-jsonl', '-or',
        '-ef', EXT_ESTATICAS, '-nc',
    ]  # fmt: skip


def _katana_urls(s: Salida, c: Ctx) -> list[str]:
    """URLs del propio host que respondieron. Katana también lista las que solo extrajo
    del JS (CDN, APIs de terceros): esas nunca se pidieron y no son superficie del cliente."""
    out = []
    for f in jsonl(s.stdout):
        req, resp = f.get('request') or {}, f.get('response') or {}
        url = req.get('endpoint') or ''
        if 0 < (resp.get('status_code') or 0) < 400 and _host_de(url) == c.host:
            out.append(url)
    return out


def _host_de(url: str) -> str:
    return re.sub(r'^[a-z]+://([^/:?#]+).*$', r'\1', url, flags=re.IGNORECASE).lower()


# Rutas del enrutador de un SPA (Angular `path: '...'`, React/Vue `path: "/..."`), sacadas
# del JS que ya se descargó: no generan peticiones, y son superficie que un enlace no muestra.
_Q = '["\'`]'  # los bundlers modernos usan comillas invertidas
_RUTA_SPA = (
    re.compile(r'\bpath\s*:\s*' + _Q + r'(/?[a-z0-9][\w/-]{1,80})' + _Q, re.IGNORECASE),
    re.compile(
        r'routerLink' + _Q + r'?\s*[,=:]\s*' + _Q + r'(/[a-z0-9][\w/-]{1,80})' + _Q, re.IGNORECASE
    ),
)


def _rutas_spa(s: Salida, c: Ctx) -> list[str]:
    rutas = set()
    for f in jsonl(s.stdout):
        url = (f.get('request') or {}).get('endpoint') or ''
        cuerpo = (f.get('response') or {}).get('body') or ''
        if _host_de(url) != c.host or not re.search(r'\.m?js(\?|$)', url):
            continue
        for patron in _RUTA_SPA:
            for r in patron.findall(cuerpo):
                rutas.add(f'{c.url}/#/{r.lstrip("/")}')
    return sorted(rutas)


KATANA = Adaptador(
    tecnica='descubrimiento.rutas',
    herramienta='katana',
    imagen='salvoconducto/katana:1.9.0',
    argv=_katana_argv,
    parsear=lambda s, c: hallazgos_de_rutas(_katana_urls(s, c), 'katana'),
    superficie=lambda s, c: {'urls': _katana_urls(s, c), 'rutas_spa': _rutas_spa(s, c)},
)


# ---------------------------------------------------------------- ffuf (contenido)


def _ffuf_hits(s: Salida) -> list[str]:
    return [f['url'] for f in jsonl(s.stdout) if f.get('url')]


def _redirige_a_otra_ruta(f: dict) -> bool:
    """Un 3xx hacia otra ruta (el login, la portada) no prueba que el recurso sea
    accesible: DVWA responde /phpinfo.php con 302 → login.php. El 301 de un directorio a
    sí mismo con barra (/ftp → /ftp/) sí lo prueba."""
    if not 300 <= int(f.get('status') or 0) < 400:
        return False
    destino = urlsplit(urljoin(f['url'], f.get('redirectlocation') or ''))
    return destino.path.rstrip('/') != urlsplit(f['url']).path.rstrip('/')


def _ffuf_accesibles(s: Salida) -> list[str]:
    """401 = la ruta existe pero pide credenciales: está protegida, no expuesta (sigue en
    la superficie, no es hallazgo)."""
    return [
        f['url']
        for f in jsonl(s.stdout)
        if f.get('url') and int(f.get('status') or 0) != 401 and not _redirige_a_otra_ruta(f)
    ]


FFUF = Adaptador(
    tecnica='descubrimiento.rutas',
    herramienta='ffuf',
    imagen='salvoconducto/ffuf:2.3.0',
    argv=lambda c: [
        '-u',
        f'{c.url}/FUZZ',
        '-w',
        '/opt/wordlists/common.txt',
        '-x',
        PROXY,
        '-rate',
        c.rl,
        '-t',
        '1',
        '-ac',
        '-json',
        '-s',
        '-noninteractive',
        '-timeout',
        '10',
        '-maxtime',
        '1800',
        '-fc',
        '403',
    ],  # fmt: skip
    parsear=lambda s, c: hallazgos_de_rutas(_ffuf_accesibles(s), 'ffuf'),
    superficie=lambda s, c: {'rutas': _ffuf_hits(s)},
)


# ---------------------------------------------------------------- nuclei

PLANTILLAS = '/opt/nuclei-templates/http/'
# N3 es detección SIN explotar. Además de lo que nuclei marca `intrusive`, `dos` y `fuzz`,
# quedan fuera las plantillas que mandan carga de ataque (RCE, inyección, lectura de
# archivos, SSRF…): detectar así es explotar, y eso es N4/N5 con su propia autorización.
ETAGS = ','.join(
    [
        'intrusive', 'dos', 'fuzz', 'bruteforce', 'brute-force', 'default-login', 'oast',
        'rce', 'sqli', 'xss', 'lfi', 'rfi', 'ssrf', 'xxe', 'ssti', 'injection', 'traversal',
        'deserialization', 'fileupload', 'file-upload', 'auth-bypass', 'takeover-exploit',
    ]
)  # fmt: skip
EXCLUIR_UNSAFE = '/opt/nuclei-excluir-unsafe.txt'


def _nuclei_argv(c: Ctx, tags: str | None = None) -> list[str]:
    a = [
        '-u', c.url, '-t', PLANTILLAS, '-etags', ETAGS, '-et', EXCLUIR_UNSAFE,
        '-proxy', PROXY, '-rl', c.rl,
        '-c', '2', '-bs', '1', '-timeout', '10', '-retries', '0', '-jsonl', '-or', '-silent',
        '-nc',
    ]  # fmt: skip
    return a + (['-tags', tags] if tags else [])


def _nuclei(s: Salida, c: Ctx) -> list[Hallazgo]:
    out = []
    for f in jsonl(s.stdout):
        info = f.get('info') or {}
        clasif = info.get('classification') or {}
        refs = info.get('reference') or []
        extraidos = f.get('extracted-results') or []
        out.append(
            Hallazgo(
                tecnica='',
                herramienta='nuclei',
                regla=f.get('template-id'),
                host=c.host,
                url=f.get('matched-at') or f.get('url'),
                titulo=info.get('name') or f.get('template-id') or 'nuclei',
                descripcion=(info.get('description') or '').strip(),
                severidad_herramienta=severidad_de(info.get('severity')),
                referencias=[r for r in (refs if isinstance(refs, list) else [refs]) if r][:8],
                cwe=_cwe(clasif.get('cwe-id')),
                remediacion=info.get('remediation'),
                datos={
                    'matcher': f.get('matcher-name'),
                    'extraidos': [enmascarar(str(x))[:300] for x in extraidos[:5]],
                    'cve': clasif.get('cve-id'),
                },
            )
        )
    return out


NUCLEI = Adaptador(
    tecnica='vuln.plantillas_no_intrusivas',
    herramienta='nuclei',
    imagen='salvoconducto/nuclei:3.11.1',
    argv=_nuclei_argv,
    parsear=_nuclei,
    timeout=7200,
)
NUCLEI_TAKEOVER = Adaptador(
    tecnica='vuln.takeover',
    herramienta='nuclei',
    imagen='salvoconducto/nuclei:3.11.1',
    argv=lambda c: _nuclei_argv(c, 'takeover'),
    parsear=_nuclei,
)


# ---------------------------------------------------------------- ZAP baseline

_ZAP_RIESGO = {'0': 'info', '1': 'baja', '2': 'media', '3': 'alta'}
_ZAP_CONFIG = (
    '-dir /tmp/zap-home -config start.checkForUpdates=false '
    '-config network.connection.httpProxy.enabled=true '
    '-config network.connection.httpProxy.host=127.0.0.1 '
    '-config network.connection.httpProxy.port=8080 -config spider.thread=1'
)


def _zap(s: Salida, c: Ctx) -> list[Hallazgo]:
    rep = _linea_json(s.archivos.get('zap.json', b'').decode('utf-8', 'replace'))
    out = []
    for sitio in (rep or {}).get('site', []) if isinstance(rep, dict) else []:
        for al in sitio.get('alerts', []):
            inst = al.get('instances') or [{}]
            out.append(
                Hallazgo(
                    tecnica='',
                    herramienta='zap',
                    regla=str(al.get('alertRef') or al.get('pluginid')),
                    host=c.host,
                    url=inst[0].get('uri'),
                    titulo=al.get('name') or al.get('alert') or 'ZAP',
                    descripcion=_sin_html(al.get('desc')),
                    severidad_herramienta=_ZAP_RIESGO.get(str(al.get('riskcode')), 'info'),
                    remediacion=_sin_html(al.get('solution')) or None,
                    referencias=[
                        r for r in re.findall(r'https?://[^\s<]+', al.get('reference') or '')
                    ][:6],
                    cwe=_cwe(al.get('cweid')),
                    datos={
                        'confianza': al.get('confidence'),
                        'instancias': len(al.get('instances') or []),
                        'evidencia': enmascarar(str(inst[0].get('evidence') or ''))[:300],
                    },
                )
            )
    return out


def _zap_exito(s: Salida) -> str | None:
    # zap-baseline sale 1 (fallas) o 2 (avisos) cuando encontró cosas: no es un error.
    if 'zap.json' in s.archivos:
        return None
    return f'ZAP no generó el reporte (salida {s.codigo}): {s.stderr.strip()[-300:]}'


ZAP = Adaptador(
    tecnica='vuln.dast_pasivo',
    herramienta='zap',
    imagen='salvoconducto/zap:2.17.1',
    argv=lambda c: [
        'zap-baseline.py',
        '-t',
        c.url,
        '-m',
        '2',
        '-J',
        'zap.json',
        '-I',
        '-z',
        _ZAP_CONFIG,
    ],
    parsear=_zap,
    exito=_zap_exito,
    docker_extra=('-e', 'HOME=/tmp'),
    dir_salida='/zap/wrk',
    timeout=3600,
)


# ---------------------------------------------------------------- testssl (TCP directo)

_TESTSSL_SEV = {'LOW': 'baja', 'MEDIUM': 'media', 'HIGH': 'alta', 'CRITICAL': 'critica'}


def _testssl(s: Salida, c: Ctx) -> list[Hallazgo]:
    datos = _linea_json(s.archivos.get('testssl.json', b'').decode('utf-8', 'replace'))
    out = []
    for f in datos if isinstance(datos, list) else []:
        sev = _TESTSSL_SEV.get(str(f.get('severity', '')).upper())
        if sev is None:
            continue
        out.append(
            Hallazgo(
                tecnica='',
                herramienta='testssl',
                regla=f.get('id'),
                host=c.host,
                url=f'{c.host}:{c.puerto}',
                titulo=f'TLS: {f.get("id")} · {f.get("finding", "")}'[:160],
                descripcion=f.get('finding', ''),
                severidad_herramienta=sev,
                cwe=_cwe(f.get('cwe')),
                datos={'cve': f.get('cve')},
            )
        )
    return out


TESTSSL = Adaptador(
    tecnica='tls.escaneo',
    herramienta='testssl',
    imagen='salvoconducto/testssl:3.2.5',
    argv=lambda c: [
        '--warnings',
        'off',
        '--color',
        '0',
        '--quiet',
        '--sneaky',
        '--jsonfile',
        '/salvo/out/testssl.json',
        f'{c.host}:{c.puerto}',
    ],  # fmt: skip
    parsear=_testssl,
    exito=lambda s: (
        None if 'testssl.json' in s.archivos else f'testssl sin reporte: {s.stderr[-300:]}'
    ),
    directo=True,
    solo_tls=True,
    timeout=3600,
)


# ---------------------------------------------------------------- naabu (TCP directo)


def _naabu_puertos(s: Salida) -> list[int]:
    return sorted({int(f['port']) for f in jsonl(s.stdout) if f.get('port')})


NAABU = Adaptador(
    tecnica='descubrimiento.puertos',
    herramienta='naabu',
    imagen='salvoconducto/naabu:2.8.0',
    # Solo los puertos del plan: el kernel no deja tocar otros, y escanear lo que no se
    # puede alcanzar solo produce ruido en la bitácora.
    argv=lambda c: [
        '-host',
        c.host,
        '-p',
        ','.join(map(str, c.puertos)),
        '-s',
        'c',
        '-rate',
        c.rl,
        '-c',
        '1',
        '-retries',
        '1',
        '-timeout',
        '2s',
        '-json',
        '-silent',
    ],  # fmt: skip
    superficie=lambda s, c: {'puertos_abiertos': _naabu_puertos(s)},
    directo=True,
    por_host=True,
)


# ---------------------------------------------------------------- schemathesis (solo GET)


def _schemathesis(s: Salida, c: Ctx) -> list[Hallazgo]:
    out = []
    crudo = s.archivos.get('reporte.ndjson', b'').decode('utf-8', 'replace')
    vistos = set()
    for ev in jsonl(crudo):
        for falla in _fallas_schemathesis(ev):
            clave = (falla.get('operacion'), falla.get('check'))
            if clave in vistos:
                continue
            vistos.add(clave)
            out.append(
                Hallazgo(
                    tecnica='',
                    herramienta='schemathesis',
                    regla=falla.get('check'),
                    host=c.host,
                    url=f'{c.url}{falla.get("ruta") or ""}',
                    titulo=f'API: {falla.get("check")} en {falla.get("operacion")}',
                    descripcion=enmascarar(str(falla.get('mensaje') or ''))[:1500],
                    severidad_herramienta='media'
                    if falla.get('check') == 'not_a_server_error'
                    else 'baja',
                )
            )
    return out


def _fallas_schemathesis(ev: dict) -> list[dict]:
    """El NDJSON de schemathesis 4 anida las fallas en eventos ScenarioFinished; se buscan
    de forma tolerante para no atarse a un esquema interno que cambia entre versiones."""
    out = []

    def rec(x, operacion=None):
        if isinstance(x, dict):
            op = x.get('label') or x.get('operation') or operacion
            if 'failure' in x or ('check' in x and x.get('status') == 'FAILURE'):
                f = x.get('failure') or x
                out.append(
                    {
                        'check': x.get('name') or f.get('code') or x.get('check'),
                        'operacion': op,
                        'mensaje': f.get('title') or f.get('message'),
                        'ruta': (op or '').split(' ', 1)[-1] if op else None,
                    }
                )
            for v in x.values():
                rec(v, op)
        elif isinstance(x, list):
            for v in x:
                rec(v, operacion)

    rec(ev)
    return out


SCHEMATHESIS = Adaptador(
    tecnica='vuln.api_lectura',
    herramienta='schemathesis',
    imagen='salvoconducto/schemathesis:4.35.3',
    # v4 es destructivo por defecto y quitó --dry-run: se filtra a GET, sin fase stateful
    # (encadena POST) y el proxy rechaza cualquier otro método aunque se cuele.
    argv=lambda c: [
        'run',
        f'{c.url}{c.extra.get("spec", "/openapi.json")}',
        '--url',
        c.url,
        '--include-method',
        'GET',
        '--phases',
        'examples,coverage,fuzzing',
        '--proxy',
        PROXY,
        '--rate-limit',
        f'{c.rl}/s',
        '--workers',
        '1',
        '--max-examples',
        '20',
        '--request-timeout',
        '10',
        '--report',
        'ndjson',
        '--report-ndjson-path',
        '/salvo/out/reporte.ndjson',
        '--no-color',
    ],  # fmt: skip
    parsear=_schemathesis,
    exito=lambda s: (
        None
        if 'reporte.ndjson' in s.archivos
        else f'schemathesis sin reporte: {s.stderr[-300:] or s.stdout[-300:]}'
    ),
    timeout=3600,
)


# ---------------------------------------------------------------- secretos en JS (offline)

MAX_JS = 2 * 1024 * 1024


def _preparar_js(previas: dict[str, Salida], dir_trabajo) -> None:
    """Escribe los JS que bajó katana en la carpeta de entrada del analizador, más un
    índice archivo → URL para que el hallazgo diga de dónde salió el secreto."""
    from pathlib import Path

    d = Path(dir_trabajo)
    indice = {}
    for i, f in enumerate(jsonl(previas['katana'].stdout) if 'katana' in previas else []):
        url = (f.get('request') or {}).get('endpoint', '')
        resp = f.get('response') or {}
        tipo = str((resp.get('headers') or {}).get('content_type', '')) + url
        cuerpo = resp.get('body') or ''
        if 'javascript' not in tipo and not re.search(r'\.m?js(\?|$)', url):
            continue
        if not cuerpo or len(cuerpo) > MAX_JS:
            continue
        nombre = f'js-{i:05d}.js'
        (d / nombre).write_text(cuerpo, encoding='utf-8')
        indice[nombre] = url
    (d / 'indice.json').write_text(json.dumps(indice), encoding='utf-8')


def _betterleaks(s: Salida, c: Ctx) -> list[Hallazgo]:
    rep = _linea_json(s.stdout)
    indice = _linea_json(s.archivos.get('indice.json', b'{}').decode()) or {}
    out = []
    for f in rep if isinstance(rep, list) else []:
        archivo = str(f.get('File', '')).rsplit('/', 1)[-1]
        regla = f.get('RuleID') or 'secreto'
        out.append(
            Hallazgo(
                tecnica='',
                herramienta='betterleaks',
                regla=regla,
                host=c.host or re.sub(r'^[a-z]+://([^/:]+).*$', r'\1', indice.get(archivo, '')),
                url=indice.get(archivo),
                titulo=f'Posible secreto en JavaScript público: {f.get("Description") or regla}',
                descripcion='El código que descarga cualquier visitante contiene un valor con '
                'forma de credencial. No se probó contra su servicio (eso no es una técnica '
                'de salvoconducto): confirmar con el cliente si es real y rotarlo.',
                severidad_herramienta='alta',
                datos={
                    'linea': f.get('StartLine'),
                    'fragmento': enmascarar(str(f.get('Match', '')))[:200],
                },
            )
        )
    return out


BETTERLEAKS = Adaptador(
    tecnica='secretos.js_publico',
    herramienta='betterleaks',
    imagen='salvoconducto/betterleaks:1.10.1',
    argv=lambda c: [
        'dir',
        '/salvo/in',
        '--no-banner',
        '--redact',
        '-f',
        'json',
        '-r',
        '-',
        '--exit-code',
        '0',
        '--max-target-megabytes',
        '2',
    ],  # fmt: skip
    parsear=_betterleaks,
    preparar=_preparar_js,
    offline=True,
)
KATANA_JS = Adaptador(
    tecnica='secretos.js_publico',
    herramienta='katana',
    imagen=KATANA.imagen,
    argv=lambda c: [a for a in _katana_argv(c) if a != '-or'],  # aquí sí hacen falta los cuerpos
)


ADAPTADORES: dict[str, list[Adaptador]] = {
    HTTPX.tecnica: [HTTPX],
    'descubrimiento.rutas': [KATANA, FFUF],
    'descubrimiento.puertos': [NAABU],
    'tls.escaneo': [TESTSSL],
    'vuln.plantillas_no_intrusivas': [NUCLEI],
    'vuln.takeover': [NUCLEI_TAKEOVER],
    'vuln.dast_pasivo': [ZAP],
    'vuln.api_lectura': [SCHEMATHESIS],
    'secretos.js_publico': [KATANA_JS, BETTERLEAKS],
}
