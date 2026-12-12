"""Laboratorios locales (Juice Shop, …) para recorrer el flujo completo sin tocar a nadie.

Todo vive en la red Docker `salvo-lab`, en TEST-NET-1 (192.0.2.0/24, RFC 5737): rangos
que no existen en internet y no gastan el pool de redes de Docker. El guardián solo
acepta un objetivo `entorno: laboratorio` si `verificados()` confirma, por la API de
Docker, que es un contenedor que levantó esta CLI con su etiqueta y su IP fija.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
from pathlib import Path

from salvoconducto import red

RED = 'salvo-lab'
SUBRED = '192.0.2.0/24'
IP_DNS = '192.0.2.53'
IP_COMPUERTA = '192.0.2.2'
DOMINIO = 'lab.test'
ETIQUETA = 'salvoconducto.lab'


def _bench() -> Path:
    from salvoconducto.catalogo import raiz_datos

    return raiz_datos() / 'bench'


def labs() -> dict[str, dict]:
    """Cada laboratorio se declara en `bench/<nombre>/lab.yml`:
    host, ip (TEST-NET-1), puerto, licencia y UNA de dos formas de levantarlo:
      imagen: <ref@sha256>                → un contenedor
      compose: compose.yml                → varios; el servicio de frente se llama
                                            salvo-lab-<nombre>, lleva la etiqueta y la IP
    Opcionales: construir (imagen local a partir de un Dockerfile de la carpeta) y
    semilla: true (la app recibe SALVO_SEMILLA; se rota cada vez que se crea) y
    preparar: preparar.py (arnés que corre al crear el lab; deja las cuentas de prueba).
    """
    import yaml

    out = {}
    for f in sorted(_bench().glob('*/lab.yml')):
        d = yaml.safe_load(f.read_text(encoding='utf-8'))
        d['dir'] = f.parent
        out[f.parent.name] = d
    return out


def lab(nombre: str) -> dict:
    todos = labs()
    if nombre not in todos:
        raise KeyError(f'laboratorio desconocido: {nombre} (hay: {", ".join(todos)})')
    return todos[nombre]


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(['docker', *args], capture_output=True, text=True, check=check)


def dir_lab() -> Path:
    base = os.environ.get('XDG_DATA_HOME') or str(Path.home() / '.local' / 'share')
    d = Path(base) / 'salvoconducto' / 'lab'
    d.mkdir(parents=True, exist_ok=True)
    return d


def _zona() -> dict:
    p = dir_lab() / 'zona.json'
    return json.loads(p.read_text()) if p.exists() else {}


def _guardar_zona(z: dict) -> None:
    (dir_lab() / 'zona.json').write_text(json.dumps(z, indent=1))


def asegurar_red() -> None:
    if _docker('network', 'inspect', RED, check=False).returncode != 0:
        _docker(
            'network',
            'create',
            '--driver',
            'bridge',
            '--subnet',
            SUBRED,
            '--label',
            f'{ETIQUETA}=red',
            RED,
        )


def _existe(nombre: str) -> bool:
    """Si el contenedor existe pero está detenido (p. ej. tras reiniciar), lo arranca."""
    r = _docker('inspect', '-f', '{{.State.Running}}', nombre, check=False)
    if r.returncode != 0:
        return False
    if r.stdout.strip() != 'true':
        _docker('start', nombre)
    return True


def _monta_zona_actual(nombre: str) -> bool:
    r = _docker('inspect', '-f', '{{json .Mounts}}', nombre, check=False)
    if r.returncode != 0:
        return False
    return any(
        m.get('Destination') == '/lab' and Path(m.get('Source', '')) == dir_lab()
        for m in json.loads(r.stdout)
    )


def _dns_arriba() -> None:
    # Si el DNS se creó con otro XDG_DATA_HOME, serviría una zona vieja (o ninguna): se recrea.
    if _existe('salvo-lab-dns'):
        if _monta_zona_actual('salvo-lab-dns'):
            return
        _docker('rm', '-f', 'salvo-lab-dns')
    script = Path(__file__).resolve().parents[2] / 'bench' / 'lab' / 'labdns.py'
    _docker(
        'run',
        '-d',
        '--name',
        'salvo-lab-dns',
        '--label',
        f'{ETIQUETA}=dns',
        '--network',
        RED,
        '--ip',
        IP_DNS,
        '--cap-drop',
        'ALL',
        '--cap-add',
        'NET_BIND_SERVICE',
        '--read-only',
        '-v',
        f'{dir_lab()}:/lab:ro',
        '-v',
        f'{script}:/lab-bin/labdns.py:ro',
        '--entrypoint',
        'python3',
        'salvoconducto/compuerta:0.1.0',
        '/lab-bin/labdns.py',
    )


def ruta_semilla(nombre: str) -> Path:
    return dir_lab() / f'{nombre}.semilla'


def _nueva_semilla(nombre: str) -> str:
    import secrets

    v = secrets.token_hex(16)
    p = ruta_semilla(nombre)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(v)
    return v


def ruta_cuentas(nombre: str) -> Path:
    return dir_lab() / f'{nombre}.cuentas'


_VAR_CUENTA = re.compile(r'^SALVO_LAB_[A-Z0-9_]{1,60}$')


def _guardar_cuentas(nombre: str, cuentas: dict) -> None:
    """Una línea `VAR='valor'` por variable (se puede `source`), 0600, fuera del repo."""
    lineas = []
    for k, v in cuentas.items():
        if not _VAR_CUENTA.match(str(k)) or not isinstance(v, str) or '\n' in v:
            raise ValueError(f'variable de cuenta inválida en la preparación de {nombre}: {k}')
        lineas.append(f'{k}={shlex.quote(v)}')
    fd = os.open(ruta_cuentas(nombre), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(''.join(x + '\n' for x in lineas))


def cuentas(nombre: str) -> dict[str, str]:
    """Las cuentas de prueba que dejó `preparar` ({} si el lab no las tiene)."""
    p = ruta_cuentas(nombre)
    if not p.exists():
        return {}
    out = {}
    for linea in p.read_text().splitlines():
        k, _, v = linea.partition('=')
        if _VAR_CUENTA.match(k):
            out[k] = shlex.split(v)[0] if v else ''
    return out


def cargar_cuentas(nombre: str, entorno: dict | None = None) -> list[str]:
    """Pone las cuentas del lab como variables SALVO_LAB_* (en os.environ por defecto) para
    que `request` las tome. Lo que el operador ya exportó manda. Devuelve los nombres."""
    entorno = os.environ if entorno is None else entorno
    out = []
    for k, v in cuentas(nombre).items():
        entorno.setdefault(k, v)
        out.append(k)
    return out


def _preparar(lb: dict, nombre: str) -> None:
    """Arnés del laboratorio (no es tráfico de auditoría): corre `preparar.py` una vez, al
    crear el lab, en un contenedor efímero de la red salvo-lab. El script recibe la URL del
    frente en SALVO_LAB_URL e imprime en stdout un JSON {VAR: valor} con las cuentas."""
    from salvoconducto.peticiones import IMAGEN

    script = (lb['dir'] / lb['preparar']).resolve()
    r = _docker(
        'run', '--rm', '--network', RED, '--cap-drop', 'ALL', '--read-only',
        '--security-opt', 'no-new-privileges', '--user', '2000:2000', '--memory', '256m',
        '-e', f'SALVO_LAB_URL=http://{lb["ip"]}:{lb["puerto"]}',
        '-v', f'{script}:/lab-bin/preparar.py:ro',
        '--entrypoint', 'python3', IMAGEN, '-I', '/lab-bin/preparar.py',
        check=False,
    )  # fmt: skip
    if r.returncode != 0:
        raise RuntimeError(
            f'falló la preparación de {nombre} (bájalo y súbelo de nuevo: '
            f'salvoconducto lab down {nombre}):\n{r.stderr.strip()[-2000:]}'
        )
    ultima = (r.stdout.strip().splitlines() or ['{}'])[-1]
    _guardar_cuentas(nombre, json.loads(ultima))


def _compose(lb: dict, nombre: str, *args: str, entorno: dict | None = None):
    env = {**os.environ, 'SALVO_LAB_RED': RED, 'SALVO_LAB_IP': lb['ip'], **(entorno or {})}
    return subprocess.run(
        ['docker', 'compose', '-p', f'salvo-lab-{nombre}', '-f', str(lb['dir'] / lb['compose']), *args],
        capture_output=True, text=True, check=True, env=env,
    )  # fmt: skip


def _cuentas_sembradas(lb: dict, semilla: str) -> dict[str, str]:
    """Las cuentas de la app sembrada salen de la semilla (fallas.cuentas)."""
    import importlib.util

    spec = importlib.util.spec_from_file_location('fallas_lab', lb['dir'] / 'fallas.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    out = {}
    for rol, (usuario, clave) in m.cuentas(semilla).items():
        out[f'SALVO_LAB_{rol.upper()}_USUARIO'] = usuario
        out[f'SALVO_LAB_{rol.upper()}_CLAVE'] = clave
    return out


def arriba(nombre: str) -> dict:
    lb = lab(nombre)
    asegurar_red()
    z = _zona()
    z[lb['host']] = {'A': [lb['ip']]}
    _guardar_zona(z)
    _dns_arriba()
    cont = f'salvo-lab-{nombre}'
    if _existe(cont):
        return lb
    if c := lb.get('construir'):
        _docker('build', '-q', '-t', c['imagen'], str(lb['dir'] / c.get('contexto', '.')))
    entorno = dict(lb.get('entorno') or {})
    if lb.get('semilla'):
        semilla = _nueva_semilla(nombre)  # clave rotada en cada creación
        entorno['SALVO_SEMILLA'] = semilla
        _guardar_cuentas(nombre, _cuentas_sembradas(lb, semilla))
    if lb.get('compose'):
        _compose(lb, nombre, 'up', '-d', '--wait', entorno=entorno)
        if lb.get('preparar'):
            _preparar(lb, nombre)
        return lb
    args = ['run', '-d', '--name', cont, '--label', f'{ETIQUETA}={nombre}',
            '--network', RED, '--ip', lb['ip']]  # fmt: skip
    for k in entorno:
        args += ['-e', k]  # el valor va por el entorno del proceso: la semilla no queda en argv
    subprocess.run(
        ['docker', *args, lb['imagen'] if 'imagen' in lb else lb['construir']['imagen']],
        capture_output=True, text=True, check=True, env={**os.environ, **entorno},
    )  # fmt: skip
    if lb.get('preparar'):
        _preparar(lb, nombre)
    return lb


def abajo(nombre: str) -> None:
    lb = lab(nombre)
    if lb.get('compose'):
        # Los datos son ficticios: el próximo `up` siembra de cero.
        _compose(lb, nombre, 'down', '-v')
    else:
        _docker('rm', '-f', f'salvo-lab-{nombre}', check=False)


def verificados() -> dict[str, list[str]]:
    """host -> [ip] de los laboratorios que de verdad están corriendo con su etiqueta y su IP."""
    out: dict[str, list[str]] = {}
    for nombre, lb in labs().items():
        r = _docker('inspect', f'salvo-lab-{nombre}', check=False)
        if r.returncode != 0:
            continue
        info = json.loads(r.stdout)[0]
        if not info['State']['Running'] or info['Config']['Labels'].get(ETIQUETA) != nombre:
            continue
        ip = info['NetworkSettings']['Networks'].get(RED, {}).get('IPAddress')
        if ip == lb['ip']:
            out[lb['host']] = [ip]
    return out


def publicar_token(token: str) -> None:
    """Hace de 'cliente' del laboratorio: publica el TXT de control en la zona local."""
    from salvoconducto.control import CLAVE_TXT, PREFIJO_DNS

    z = _zona()
    z[PREFIJO_DNS + DOMINIO] = {'TXT': [CLAVE_TXT + token]}
    _guardar_zona(z)


def txt(nombre: str) -> list[str]:
    return red.consultar_txt(nombre, servidores=[IP_DNS])
