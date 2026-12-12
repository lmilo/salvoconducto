"""Addon de mitmproxy de la compuerta: aplica el plan a CADA petición HTTP(S).

Comprueba host, SNI, puerto, ruta, método y ventana; aplica el ritmo pactado por host;
y anota cada petición (permitida o bloqueada) en /var/log/salvo/proxy.jsonl, que la CLI
pasa a la bitácora encadenada. El TLS se intercepta para ver el Host real dentro del
túnel (evita domain fronting en CDN e IP compartida)."""

import asyncio
import fnmatch
import json
import re
import time
from pathlib import Path

from mitmproxy import http

CONFIG = Path('/etc/salvo/compuerta.json')
LOG = Path('/var/log/salvo/proxy.jsonl')
LECTURA = {'GET', 'HEAD', 'OPTIONS'}


# La ruta va al log en disco: nunca valores de la query ni credenciales/tokens incrustados
# en el camino (las plantillas meten `user@host`, JWT, etc.). Solo stdlib: corre en la imagen.
_EN_CAMINO = (
    re.compile(r'eyJ[\w-]{4,}\.[\w-]{4,}(\.[\w-]*)?'),  # JWT
    re.compile(r'[^/@:]*:[^/@]*@'),  # usuario:clave@
    re.compile(r'[\w.%+-]+@'),  # usuario@
)


def ruta_segura(ruta: str) -> str:
    camino, _, query = ruta.partition('?')
    for r in _EN_CAMINO:
        camino = r.sub('***@' if r.pattern.endswith('@') else '***', camino)
    if query:
        nombres = [q.split('=', 1)[0][:40] for q in query.split('&') if q]
        camino += '?' + '&'.join(f'{n}=***' for n in nombres)
    return camino[:200]


class Compuerta:
    def __init__(self):
        self._mtime = -1.0
        self.cfg: dict = {}
        self.proximo: dict[str, float] = {}

    def _cfg(self) -> dict:
        m = CONFIG.stat().st_mtime if CONFIG.exists() else 0.0
        if m != self._mtime:
            self.cfg = json.loads(CONFIG.read_text()) if CONFIG.exists() else {}
            self._mtime = m
        return self.cfg

    def _log(self, **kw):
        kw['ts'] = time.time()
        with LOG.open('a') as f:
            f.write(json.dumps(kw, ensure_ascii=False) + '\n')

    def _motivo(
        self, host: str, puerto: int, ruta: str | None, metodo: str | None, sni: str | None
    ) -> str | None:
        c = self._cfg()
        if not c.get('abierta') or time.time() >= c.get('hasta_epoch', 0):
            return 'compuerta cerrada o autorización vencida'
        h = c.get('hosts', {}).get(host.lower().rstrip('.'))
        if h is None:
            return f'{host} no está en el plan'
        if sni is not None and sni.lower().rstrip('.') != host.lower().rstrip('.'):
            return f'SNI {sni} distinto del Host {host} (domain fronting)'
        if puerto not in h['puertos']:
            return f'puerto {puerto} fuera del plan'
        if ruta is not None:
            camino = ruta.split('?', 1)[0]
            if not any(fnmatch.fnmatchcase(camino, r) for r in h['rutas']):
                return f'ruta {camino} fuera del plan'
            for ex in c.get('exclusiones_ruta', []):
                eh, _, pat = ex.partition('/')
                if fnmatch.fnmatchcase(host, eh) and fnmatch.fnmatchcase(camino, '/' + pat):
                    return f'ruta {camino} excluida'
        if metodo is not None and metodo not in LECTURA and metodo not in h.get('metodos', []):
            return f'método {metodo} no autorizado para {host}'
        return None

    def http_connect(self, flow: http.HTTPFlow):
        r = flow.request
        if m := self._motivo(r.host, r.port, None, None, None):
            flow.response = http.Response.make(403, f'salvoconducto: {m}'.encode())
            self._log(evento='bloqueo', fase='connect', host=r.host, puerto=r.port, motivo=m)

    async def requestheaders(self, flow: http.HTTPFlow):
        r = flow.request
        host = r.host_header or r.host
        host = host.rsplit(':', 1)[0] if host.count(':') == 1 else host
        sni = flow.client_conn.sni if r.scheme == 'https' else None
        if host.lower() != r.host.lower():
            m = f'Host {host} distinto del destino {r.host}'
        else:
            m = self._motivo(host, r.port, r.path, r.method, sni)
        if m:
            flow.response = http.Response.make(403, f'salvoconducto: {m}'.encode())
            self._log(
                evento='bloqueo', host=host, metodo=r.method, ruta=ruta_segura(r.path), motivo=m
            )
            return
        rps = float(self._cfg().get('rps', 1.0)) or 1.0
        ahora = time.monotonic()
        turno = max(ahora, self.proximo.get(host, 0.0))
        self.proximo[host] = turno + 1.0 / rps
        if turno > ahora:
            await asyncio.sleep(turno - ahora)

    def response(self, flow: http.HTTPFlow):
        r = flow.request
        if (
            flow.response
            and flow.response.content
            and flow.response.content.startswith(b'salvoconducto:')
        ):
            return
        self._log(
            evento='peticion',
            host=r.host,
            ip=(flow.server_conn.peername or [None])[0],
            metodo=r.method,
            ruta=ruta_segura(r.path),
            estado=flow.response.status_code if flow.response else None,
        )

    def server_connect(self, data):
        # Última barrera: nada se conecta a un destino que no sea un host del plan.
        host = (data.server.address or ('', 0))[0]
        if host not in self._cfg().get('hosts', {}):
            data.server.error = f'salvoconducto: conexión a {host} fuera del plan'
            self._log(evento='bloqueo', fase='server_connect', host=host, motivo='fuera del plan')


addons = [Compuerta()]
