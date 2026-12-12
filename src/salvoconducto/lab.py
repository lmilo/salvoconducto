"""Laboratorios locales (Juice Shop, …) para recorrer el flujo completo sin tocar a nadie.

Todo vive en la red Docker `salvo-lab`, en TEST-NET-1 (192.0.2.0/24, RFC 5737): rangos
que no existen en internet y no gastan el pool de redes de Docker. El guardián solo
acepta un objetivo `entorno: laboratorio` si `verificados()` confirma, por la API de
Docker, que es un contenedor que levantó esta CLI con su etiqueta y su IP fija.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from salvoconducto import red

RED = 'salvo-lab'
SUBRED = '192.0.2.0/24'
IP_DNS = '192.0.2.53'
IP_COMPUERTA = '192.0.2.2'
DOMINIO = 'lab.test'
ETIQUETA = 'salvoconducto.lab'

LABS: dict[str, dict] = {
    'juice-shop': {
        'imagen': 'bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd',
        'host': 'juice.lab.test',
        'ip': '192.0.2.10',
        'puerto': 3000,
        'licencia': 'MIT',
    },
}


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


def arriba(nombre: str) -> dict:
    lab = LABS[nombre]
    asegurar_red()
    z = _zona()
    z[lab['host']] = {'A': [lab['ip']]}
    _guardar_zona(z)
    _dns_arriba()
    cont = f'salvo-lab-{nombre}'
    if not _existe(cont):
        _docker(
            'run',
            '-d',
            '--name',
            cont,
            '--label',
            f'{ETIQUETA}={nombre}',
            '--network',
            RED,
            '--ip',
            lab['ip'],
            lab['imagen'],
        )
    return lab


def abajo(nombre: str) -> None:
    _docker('rm', '-f', f'salvo-lab-{nombre}', check=False)


def verificados() -> dict[str, list[str]]:
    """host -> [ip] de los laboratorios que de verdad están corriendo con su etiqueta y su IP."""
    out: dict[str, list[str]] = {}
    for nombre, lab in LABS.items():
        r = _docker('inspect', f'salvo-lab-{nombre}', check=False)
        if r.returncode != 0:
            continue
        info = json.loads(r.stdout)[0]
        if not info['State']['Running'] or info['Config']['Labels'].get(ETIQUETA) != nombre:
            continue
        ip = info['NetworkSettings']['Networks'].get(RED, {}).get('IPAddress')
        if ip == lab['ip']:
            out[lab['host']] = [ip]
    return out


def publicar_token(token: str) -> None:
    """Hace de 'cliente' del laboratorio: publica el TXT de control en la zona local."""
    from salvoconducto.control import CLAVE_TXT, PREFIJO_DNS

    z = _zona()
    z[PREFIJO_DNS + DOMINIO] = {'TXT': [CLAVE_TXT + token]}
    _guardar_zona(z)


def txt(nombre: str) -> list[str]:
    return red.consultar_txt(nombre, servidores=[IP_DNS])
