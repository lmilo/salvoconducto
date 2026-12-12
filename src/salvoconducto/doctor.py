"""Diagnóstico del entorno (`salvoconducto doctor`). Cada revisión devuelve
(estado, nombre, mensaje) con estado ok | aviso | falla.

Las funciones de evaluación son puras (reciben dicts o rutas) para probarlas sin Docker ni
settings reales; solo `revisar()` toca el sistema.

La capa 4 (sandbox y hooks de Claude Code) es un extra: si falta algo se reporta como
`aviso`, no como `falla`, porque la garantía es la compuerta de red (capa 2) y sigue
funcionando igual."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from . import llaves

Resultado = tuple[str, str, str]


def _imagenes() -> tuple[str, ...]:
    # Se derivan de los adaptadores: una imagen nueva no puede quedar fuera del chequeo.
    from salvoconducto.adaptadores import ADAPTADORES
    from salvoconducto.compuerta import IMAGEN
    from salvoconducto.peticiones import IMAGEN as PETICION

    return tuple(sorted({IMAGEN, PETICION, *(ad.imagen for c in ADAPTADORES.values() for ad in c)}))


IMAGENES: tuple[str, ...] = _imagenes()

GHCR_BASE = 'ghcr.io/lmilo'
# Identidad del certificado keyless que emite el workflow imagenes.yml (ver .github/workflows).
# Admite corridas por tag (v1.0) y por rama (prueba con workflow_dispatch).
COSIGN_IDENTIDAD = r'^https://github\.com/lmilo/salvoconducto/\.github/workflows/imagenes\.yml@refs/(tags|heads)/.+$'
COSIGN_EMISOR = 'https://token.actions.githubusercontent.com'

MANAGED_SETTINGS = Path('/etc/claude-code/managed-settings.json')
_CAPA4_APAGADA = (
    'La capa 4 (sandbox de Claude Code) está apagada; la compuerta sigue funcionando igual.'
)


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(['docker', *args], capture_output=True, text=True, timeout=15)


def docker_disponible() -> bool:
    if not shutil.which('docker'):
        return False
    try:
        return _docker('version', '--format', '{{.Server.Version}}').returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def imagenes_presentes(imagenes: tuple[str, ...] = IMAGENES) -> set[str]:
    presentes = set()
    for img in imagenes:
        try:
            if _docker('image', 'inspect', img).returncode == 0:
                presentes.add(img)
        except (OSError, subprocess.SubprocessError):
            break
    return presentes


def evaluar_docker(disponible: bool) -> Resultado:
    if disponible:
        return ('ok', 'docker', 'Docker responde.')
    return ('falla', 'docker', 'Docker no está disponible: sin él no hay compuerta ni laboratorio.')


def evaluar_imagenes(presentes: set[str], imagenes: tuple[str, ...] = IMAGENES) -> list[Resultado]:
    out = []
    for img in imagenes:
        if img in presentes:
            out.append(('ok', f'imagen {img}', 'presente.'))
        else:
            out.append(
                ('falla', f'imagen {img}', 'falta; constrúyela desde el directorio del repo.')
            )
    return out


def nombre_remoto(local: str) -> str:
    """`salvoconducto/nuclei:3.11.1` → `ghcr.io/lmilo/salvoconducto-nuclei:3.11.1`."""
    cuerpo = local.split('/', 1)[1] if '/' in local else local
    herramienta, _, version = cuerpo.partition(':')
    ref = f'{GHCR_BASE}/salvoconducto-{herramienta}'
    return f'{ref}:{version}' if version else ref


def cosign_disponible() -> bool:
    return shutil.which('cosign') is not None


def verificar_firma(ref: str, correr=None) -> bool:
    """True si cosign valida la firma keyless del workflow sobre `ref` (toca la red)."""
    correr = correr or (
        lambda *a: subprocess.run(['cosign', *a], capture_output=True, text=True, timeout=60)
    )
    r = correr(
        'verify',
        '--certificate-identity-regexp',
        COSIGN_IDENTIDAD,
        '--certificate-oidc-issuer',
        COSIGN_EMISOR,
        ref,
    )
    return r.returncode == 0


def evaluar_firmas(
    presentes: set[str],
    cosign_disp: bool,
    verificar,
    imagenes: tuple[str, ...] = IMAGENES,
) -> list[Resultado]:
    """Verifica la firma del equivalente en GHCR de cada imagen presente. Sin cosign avisa,
    no falla: el build local sigue siendo válido. Una firma INVÁLIDA sí es falla; que la
    imagen no esté publicada o no esté firmada es aviso."""
    objetivo = [img for img in imagenes if img in presentes]
    if not objetivo:
        return [('aviso', 'firmas', 'ninguna imagen presente que verificar.')]
    if not cosign_disp:
        return [
            (
                'aviso',
                'firmas',
                'cosign no está instalado: no se verifica la firma GHCR. El build local sigue '
                'siendo válido. Instala cosign para comprobar la cadena de confianza.',
            )
        ]
    out: list[Resultado] = []
    for img in objetivo:
        ref = nombre_remoto(img)
        if verificar(ref):
            out.append(('ok', f'firma {img}', f'cosign verifica {ref}.'))
        else:
            out.append(
                (
                    'aviso',
                    f'firma {img}',
                    f'cosign no verificó {ref} (puede no estar publicada o firmada). '
                    'Si la bajaste de GHCR, trátala como no confiable.',
                )
            )
    return out


def evaluar_llave(ruta: Path, clave_en_entorno: bool) -> Resultado:
    """Una llave Ed25519 PKCS#8 en claro empieza por `BEGIN PRIVATE KEY`; la cifrada, por
    `BEGIN ENCRYPTED PRIVATE KEY` (ver llaves.crear)."""
    if not ruta.is_file():
        return ('falla', 'llave del operador', f'no existe {ruta}; crea una con `llave nueva`.')
    try:
        cabecera = ruta.read_text(encoding='ascii', errors='replace').splitlines()[0]
    except (OSError, IndexError):
        return ('falla', 'llave del operador', f'no se pudo leer {ruta}.')
    if 'ENCRYPTED' in cabecera:
        if clave_en_entorno:
            return ('ok', 'llave del operador', 'existe y está cifrada con SALVOCONDUCTO_CLAVE.')
        return (
            'aviso',
            'llave del operador',
            'está cifrada pero SALVOCONDUCTO_CLAVE no está definida: no podrás firmar.',
        )
    return (
        'aviso',
        'llave del operador',
        'está sin frase. Define SALVOCONDUCTO_CLAVE y recrea la llave con `llave nueva --sobrescribir` '
        'para que se cifre con esa frase.',
    )


def _leer_json(ruta: Path) -> dict:
    try:
        datos = json.loads(ruta.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return datos if isinstance(datos, dict) else {}


def cargar_settings(cwd: Path, home: Path | None = None) -> list[tuple[str, dict]]:
    """De menor a mayor precedencia: usuario, proyecto, proyecto local, gestionado."""
    home = home or Path.home()
    fuentes = [
        ('usuario', home / '.claude' / 'settings.json'),
        ('proyecto', cwd / '.claude' / 'settings.json'),
        ('proyecto local', cwd / '.claude' / 'settings.local.json'),
        ('gestionado', MANAGED_SETTINGS),
    ]
    return [(n, _leer_json(p)) for n, p in fuentes]


def evaluar_sandbox(fuentes: list[tuple[str, dict]]) -> list[Resultado]:
    """Fusiona los settings (escalares: gana la fuente de mayor precedencia; listas: unión)
    y exige lo que pide el PLAN §1.6. Claves de la doc vigente: sandbox.enabled,
    sandbox.failIfUnavailable, sandbox.allowUnsandboxedCommands,
    sandbox.network.allowUnixSockets y sandbox.network.allowAllUnixSockets."""
    escalares: dict[str, object] = {}
    sockets: list[str] = []
    for _, datos in fuentes:
        sb = datos.get('sandbox') if isinstance(datos.get('sandbox'), dict) else {}
        for clave in ('enabled', 'failIfUnavailable', 'allowUnsandboxedCommands'):
            if clave in sb:
                escalares[clave] = sb[clave]
        red = sb.get('network') if isinstance(sb.get('network'), dict) else {}
        if 'allowAllUnixSockets' in red:
            escalares['allowAllUnixSockets'] = red['allowAllUnixSockets']
        socks = red.get('allowUnixSockets')
        if isinstance(socks, list):
            sockets += [s for s in socks if isinstance(s, str)]

    faltas = []
    if escalares.get('enabled') is not True:
        faltas.append('sandbox.enabled no es true')
    if escalares.get('failIfUnavailable') is not True:
        faltas.append('falta sandbox.failIfUnavailable: true')
    if escalares.get('allowUnsandboxedCommands') is not False:
        faltas.append('falta sandbox.allowUnsandboxedCommands: false')
    if any(s.rstrip('/').endswith('docker.sock') for s in sockets):
        faltas.append('docker.sock está en los sockets Unix permitidos (equivale a root)')
    if escalares.get('allowAllUnixSockets') is True:
        faltas.append('sandbox.network.allowAllUnixSockets es true (incluye docker.sock)')

    if faltas:
        return [
            ('aviso', 'sandbox de Claude Code (capa 4)', f'{"; ".join(faltas)}. {_CAPA4_APAGADA}')
        ]
    return [('ok', 'sandbox de Claude Code (capa 4)', 'habilitado y sin salidas por docker.sock.')]


def evaluar_pdf(disponible: bool) -> Resultado:
    """El PDF del reporte es opcional: sin WeasyPrint sale igual el HTML, que se imprime
    a PDF desde cualquier navegador."""
    if disponible:
        return ('ok', 'reporte PDF', 'WeasyPrint disponible.')
    return (
        'aviso',
        'reporte PDF',
        'falta WeasyPrint: el reporte sale en HTML y Markdown. Para el PDF: `uv sync --extra pdf`.',
    )


def revisar(
    cwd: Path | None = None, home: Path | None = None, firmas: bool = False
) -> list[Resultado]:
    out: list[Resultado] = []
    docker = docker_disponible()
    out.append(evaluar_docker(docker))
    if docker:
        presentes = imagenes_presentes()
        out += evaluar_imagenes(presentes)
        if firmas:
            out += evaluar_firmas(presentes, cosign_disponible(), verificar_firma)
    else:
        out.append(('aviso', 'imágenes', 'no se revisan sin Docker.'))
    out.append(evaluar_llave(llaves.ruta_llave(), bool(os.environ.get('SALVOCONDUCTO_CLAVE'))))
    out += evaluar_sandbox(cargar_settings(cwd or Path.cwd(), home))
    from salvoconducto.reporte_html import weasyprint_disponible

    out.append(evaluar_pdf(weasyprint_disponible()))
    return out
