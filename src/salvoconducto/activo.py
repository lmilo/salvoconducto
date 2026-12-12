"""Motor activo: corre las técnicas del plan con sus adaptadores, detrás de la compuerta.

Cada corrida: decisión del guardián → contenedor con argv armado por código → salida
enmascarada y cifrada en la bóveda → hallazgos al almacén → entrada en la bitácora.
Los archivos de trabajo de las herramientas viven en un tmpfs (`$XDG_RUNTIME_DIR`)
para que la salida en claro no toque el disco.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from salvoconducto import compuerta as cmp
from salvoconducto import guardian
from salvoconducto.adaptadores import ADAPTADORES, Adaptador, Ctx, Salida, esquema_de
from salvoconducto.bitacora import Bitacora
from salvoconducto.catalogo import Catalogo
from salvoconducto.control import EstadoControl
from salvoconducto.encargo import Encargo
from salvoconducto.evidencia import Boveda
from salvoconducto.hallazgos import Almacen
from salvoconducto.models import Autorizacion

MAX_ARCHIVO = 4 * 1024 * 1024  # lo que una herramienta deje en su carpeta de salida


@dataclass
class Resultado:
    tecnica: str
    host: str
    puerto: int | None
    permitido: bool
    motivo: str = ''
    avisos: list[str] = field(default_factory=list)
    herramientas: list[dict] = field(default_factory=list)
    nuevos: int = 0
    repetidos: int = 0


def _dir_trabajo() -> Path:
    base = os.environ.get('XDG_RUNTIME_DIR')
    d = Path(tempfile.mkdtemp(prefix='salvo-', dir=base if base and Path(base).is_dir() else None))
    d.chmod(0o777)  # el UID sin privilegios del contenedor escribe aquí
    return d


def _leer_archivos(d: Path) -> dict[str, bytes]:
    out = {}
    for p in sorted(d.rglob('*')):
        if p.is_file() and p.stat().st_size <= MAX_ARCHIVO:
            out[str(p.relative_to(d))] = p.read_bytes()
    return out


def correr_offline(ad: Adaptador, entrada: Path, timeout: int) -> subprocess.CompletedProcess:
    """Analizadores que no necesitan red (secretos sobre JS ya descargado): `--network none`."""
    args = [
        'docker', 'run', '--rm', '--network', 'none', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges', '--read-only', '--tmpfs', '/tmp:rw,size=256m',
        '--user', f'{cmp.UID_HTTP}:{cmp.UID_HTTP}', '-v', f'{entrada}:/salvo/in:ro',
        *ad.docker_extra, ad.imagen, *ad.argv(Ctx.offline()),
    ]  # fmt: skip
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


class Motor:
    def __init__(
        self,
        e: Encargo,
        a: Autorizacion,
        plan: guardian.Plan,
        cat: Catalogo,
        control: EstadoControl,
        b: Bitacora,
        c: cmp.Compuerta,
        revalidar: Callable[[], EstadoControl | None] | None = None,
    ):
        self.e, self.a, self.plan, self.cat, self.control, self.b, self.c = (
            e, a, plan, cat, control, b, c,
        )  # fmt: skip
        self.revalidar = revalidar
        self.boveda = Boveda(e.evidencia, e.id)
        self.almacen = Almacen(e.raiz / 'hallazgos.json')
        self.corridas = e.raiz / 'corridas.jsonl'
        self.superficie = e.raiz / 'superficie.json'

    # ------------------------------------------------------------ una técnica

    def ejecutar(
        self,
        tecnica: str,
        host: str,
        puerto: int | None = None,
        extra: dict[str, str] | None = None,
    ) -> Resultado:
        if self.revalidar is not None and self._control_viejo():
            # Un barrido largo dura más que la frescura que exige el guardián: se vuelve a
            # consultar el token del cliente. Si lo retiró, todo lo que sigue se bloquea.
            nuevo = self.revalidar()
            self.control = nuevo or self.control.model_copy(update={'verificado_en': None})
        o = self.plan.objetivo(host)
        puerto = puerto or (o.puertos[0] if o and o.puertos else 443)
        d = guardian.decidir(
            self.plan, self.a, self.cat, self.control, host, tecnica, puerto=puerto, ruta='/'
        )
        res = Resultado(tecnica, host, puerto, d.permitido, d.motivo, d.avisos_legales)
        if not d.permitido:
            self.b.anotar('bloqueo', objetivo=host, tecnica=tecnica, motivo_bloqueo=d.motivo)
            return res
        cadena = ADAPTADORES.get(tecnica)
        if not cadena:
            res.permitido, res.motivo = False, f'todavía no hay herramienta para {tecnica}'
            return res
        if not self.c.corriendo():
            res.permitido, res.motivo = False, 'la compuerta no está abierta'
            return res
        self.c.aplicar(self.plan)
        assert o is not None
        ctx = Ctx(
            host=d.host,
            ip=d.ip or o.ips[0],
            puerto=puerto,
            puertos=o.puertos,
            esquema=esquema_de(puerto),
            rps=self.plan.ritmo_max_rps,
            extra=extra or {},
        )
        previas: dict[str, Salida] = {}
        for ad in cadena:
            s = self._una(ad, ctx, previas)
            previas[ad.herramienta] = s
            try:
                hs = ad.parsear(s, ctx) if ad.parsear and (s.ok or s.parcial) else []
            except (ValueError, KeyError, TypeError) as ex:
                # Un formato de salida inesperado no puede tumbar el barrido: queda como
                # corrida fallida, y su control sale «no verificado» en la cobertura.
                hs, s.error = [], f'no se pudo leer la salida de {ad.herramienta}: {ex}'
            for h in hs:
                h.tecnica, h.herramienta = tecnica, ad.herramienta
                h.evidencia = [*h.evidencia, *s.piezas]
            n, r = self.almacen.agregar(hs)
            res.nuevos += n
            res.repetidos += r
            if ad.superficie and s.ok:
                self._agregar_superficie(ad.herramienta, d.host, puerto, ad.superficie(s, ctx))
            res.herramientas.append(
                {'herramienta': ad.herramienta, 'salida': s.codigo, 'error': s.error}
            )
            self._anotar_corrida(tecnica, d.host, puerto, ad, s, len(hs))
        self.c.ingerir(self.b)
        return res

    def _control_viejo(self) -> bool:
        v = self.control.verificado_en
        return v is None or datetime.now(UTC) - v > guardian.FRESCURA_CONTROL / 2

    def _una(self, ad: Adaptador, ctx: Ctx, previas: dict[str, Salida]) -> Salida:
        trabajo = _dir_trabajo()
        try:
            if ad.preparar is not None:
                ad.preparar(previas, trabajo)
            argv = ad.argv(ctx)
            if ad.offline:
                r = correr_offline(ad, trabajo, ad.timeout)
            else:
                r = cmp.ejecutar(
                    self.c,
                    ad.imagen,
                    argv,
                    directo=ad.directo,
                    montajes={str(trabajo): ad.dir_salida},
                    extra=list(ad.docker_extra),
                    timeout=ad.timeout,
                    inactividad=ad.inactividad,
                )
            archivos = _leer_archivos(trabajo)
        except subprocess.TimeoutExpired:
            return Salida(codigo=-1, stdout='', stderr='', archivos={}, error='tiempo agotado')
        finally:
            shutil.rmtree(trabajo, ignore_errors=True)
        s = Salida(codigo=r.returncode, stdout=r.stdout, stderr=r.stderr, archivos=archivos)
        s.argv = argv
        if ad.exito is not None:
            s.error = ad.exito(s)
        elif r.returncode != 0:
            s.error = f'salida {r.returncode}: {r.stderr.strip()[-300:]}'
        piezas = [self.boveda.guardar(f'{ad.herramienta}-stdout', r.stdout)] if r.stdout else []
        for nombre, datos in archivos.items():
            if not ad.offline:  # la entrada de un analizador ya está en la evidencia previa
                piezas.append(self.boveda.guardar(f'{ad.herramienta}-{Path(nombre).name}', datos))
        from salvoconducto.hallazgos import RefEvidencia

        s.piezas = [RefEvidencia(archivo=p.archivo, sha256=p.sha256) for p in piezas]
        return s

    def _anotar_corrida(
        self, tecnica: str, host: str, puerto: int, ad: Adaptador, s: Salida, n: int
    ) -> None:
        self.b.anotar(
            'accion',
            objetivo=host,
            puerto=puerto,
            tecnica=tecnica,
            herramienta=ad.herramienta,
            imagen=ad.imagen,
            argv=s.argv,
            salida=s.codigo,
            error=s.error,
            resultado=[p.sha256 for p in s.piezas],
            hallazgos=n,
        )
        with self.corridas.open('a', encoding='utf-8') as f:
            f.write(
                json.dumps(
                    {
                        'ts': datetime.now(UTC).isoformat(),
                        'tecnica': tecnica,
                        'host': host,
                        'puerto': puerto,
                        'herramienta': ad.herramienta,
                        'ok': s.ok,
                        'error': s.error,
                        'hallazgos': n,
                    },
                    ensure_ascii=False,
                )
                + '\n'
            )

    def _agregar_superficie(self, herramienta: str, host: str, puerto: int, datos: dict) -> None:
        sup = json.loads(self.superficie.read_text('utf-8')) if self.superficie.exists() else {}
        clave = f'{host}:{puerto}'
        nodo = sup.setdefault(clave, {})
        for k, v in datos.items():
            if isinstance(v, list):
                nodo[k] = sorted({*nodo.get(k, []), *v}, key=str)
            else:
                nodo[k] = v
        self.superficie.write_text(json.dumps(sup, ensure_ascii=False, indent=1), 'utf-8')

    def spec_descubierta(self, host: str, puerto: int) -> str | None:
        """Ruta de una especificación OpenAPI que el rastreo ya vio en este host."""
        if not self.superficie.exists():
            return None
        nodo = json.loads(self.superficie.read_text('utf-8')).get(f'{host}:{puerto}', {})
        for u in sorted(nodo.get('urls', []) + nodo.get('rutas', []), key=len):
            camino = re.sub(r'^[a-z]+://[^/]+', '', u).split('?', 1)[0]
            if _SPEC.search(camino) and camino.rsplit('.', 1)[-1] in ('json', 'yaml', 'yml'):
                return camino
        return None

    def corrida_request(self, tecnica: str, host: str, puerto: int, ok: bool, n: int) -> None:
        """Las peticiones grabadas del agente también cuentan como corrida de su técnica."""
        with self.corridas.open('a', encoding='utf-8') as f:
            f.write(
                json.dumps(
                    {
                        'ts': datetime.now(UTC).isoformat(),
                        'tecnica': tecnica,
                        'host': host,
                        'puerto': puerto,
                        'herramienta': 'peticion',
                        'ok': ok,
                        'error': None if ok else 'ninguna petición llegó al objetivo',
                        'hallazgos': n,
                    },
                    ensure_ascii=False,
                )
                + '\n'
            )

    def _corrida_omitida(self, tecnica: str, host: str, puerto: int, motivo: str) -> None:
        with self.corridas.open('a', encoding='utf-8') as f:
            f.write(
                json.dumps(
                    {
                        'ts': datetime.now(UTC).isoformat(),
                        'tecnica': tecnica,
                        'host': host,
                        'puerto': puerto,
                        'herramienta': None,
                        'ok': False,
                        'error': motivo,
                        'hallazgos': 0,
                    },
                    ensure_ascii=False,
                )
                + '\n'
            )

    # ------------------------------------------------------------ barrido

    def barrido(self, hasta_nivel: int = 3, solo_host: str | None = None) -> list[Resultado]:
        """Barrido determinista por niveles (N2 → N3): no gasta tokens. Lo que el plan
        excluyó ni se intenta; lo que no tiene adaptador queda en la cobertura como no
        verificado."""
        out = []
        for o in self.plan.objetivos:
            if solo_host and o.host != solo_host:
                continue
            tecnicas = sorted(
                (t for t in o.tecnicas if 2 <= self.cat.tecnicas[t].nivel <= hasta_nivel),
                key=lambda t: (self.cat.tecnicas[t].nivel, t),
            )
            for t in tecnicas:
                cadena = ADAPTADORES.get(t)
                if not cadena:
                    continue
                if cadena[0].por_host:
                    out.append(self.ejecutar(t, o.host, o.puertos[0]))
                    continue
                for p in o.puertos:
                    if cadena[0].solo_tls and esquema_de(p) != 'https':
                        continue
                    extra = None
                    if t == 'vuln.api_lectura':
                        spec = self.spec_descubierta(o.host, p)
                        if spec is None:
                            self._corrida_omitida(
                                t, o.host, p, 'no se encontró una especificación OpenAPI'
                            )
                            continue
                        extra = {'spec': spec}
                    out.append(self.ejecutar(t, o.host, p, extra))
        return out


_SPEC = re.compile(r'(openapi|swagger|api-docs)[^/]*(\.json|\.ya?ml)?$', re.IGNORECASE)


def leer_corridas(ruta: Path) -> list[dict]:
    if not ruta.exists():
        return []
    return [json.loads(x) for x in ruta.read_text('utf-8').splitlines() if x.strip()]
