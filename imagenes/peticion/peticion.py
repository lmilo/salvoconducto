"""Ejecuta UNA petición HTTP leída de stdin (JSON) por el proxy de la compuerta y escribe
la respuesta en stdout (JSON). Nunca sigue redirecciones: decide el guardián."""

import base64
import json
import sys
import urllib.error
import urllib.request

MAX = 1024 * 1024


class SinRedirecciones(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def main() -> None:
    p = json.load(sys.stdin)
    cuerpo = base64.b64decode(p['cuerpo_b64']) if p.get('cuerpo_b64') else None
    req = urllib.request.Request(
        p['url'], data=cuerpo, method=p['metodo'], headers=p.get('cabeceras') or {}
    )
    abridor = urllib.request.build_opener(SinRedirecciones())  # ProxyHandler lee HTTP(S)_PROXY
    try:
        r = abridor.open(req, timeout=float(p.get('timeout', 20)))
    except urllib.error.HTTPError as e:
        r = e
    except Exception as e:  # noqa: BLE001 — se informa al llamador, no se oculta
        json.dump({'error': f'{type(e).__name__}: {e}'}, sys.stdout)
        return
    datos = r.read(MAX + 1)
    json.dump(
        {
            'estado': r.status if hasattr(r, 'status') else r.code,
            'cabeceras': [[k, v] for k, v in r.headers.items()],
            'cuerpo_b64': base64.b64encode(datos[:MAX]).decode(),
            'truncado': len(datos) > MAX,
        },
        sys.stdout,
    )


main()
