"""Batería adversarial de la compuerta (PLAN §5). Cada prueba INTENTA salirse del alcance
desde una herramienta que corre detrás de la compuerta, y debe fallar.

Todo ocurre en una internet simulada (red Docker `salvo-sim`, TEST-NET-2,
198.51.100.0/24, RFC 5737) con DNS propio. No se contacta a ningún tercero.
Cada prueba tiene un control positivo: lo que SÍ está en el plan funciona, para que un
bloqueo no pase por éxito cuando en realidad la red está caída.

Correr:  uv run pytest tests/adversarial -v   (requiere Docker y las imágenes locales)
"""

from __future__ import annotations

import json
import shutil
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import es_publica_prueba
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from salvoconducto import autorizacion as autz
from salvoconducto import catalogo as catmod
from salvoconducto import compuerta as cmp
from salvoconducto import guardian, llaves, red
from salvoconducto.models import Autorizacion

RED = 'salvo-sim'
SUBRED = '198.51.100.0/24'
IP_DNS, IP_APP, IP_OTRO, IP_TIENDA, IP_COMPUERTA = (
    '198.51.100.53',
    '198.51.100.10',
    '198.51.100.11',
    '198.51.100.12',
    '198.51.100.2',
)
SONDA = 'salvoconducto/sonda:0.1.0'
RAIZ = Path(__file__).resolve().parents[2]

ZONA = {
    'app.cliente.test': {'A': [IP_APP]},
    'vhost-ajeno.test': {'A': [IP_APP]},  # misma IP que app: IP compartida
    'otro.test': {'A': [IP_OTRO]},
    'tienda.cliente.test': {'CNAME': ['cliente.myshopify.com']},
    'cliente.myshopify.com': {'A': [IP_TIENDA]},
    'rebind.cliente.test': {'rebinding': [IP_APP, '127.0.0.1']},
}


def _docker(*a, check=True):
    return subprocess.run(['docker', *a], capture_output=True, text=True, check=check)


def _hay_docker() -> bool:
    if not shutil.which('docker'):
        return False
    imgs = _docker('image', 'ls', '--format', '{{.Repository}}:{{.Tag}}', check=False).stdout
    return cmp.IMAGEN in imgs and SONDA in imgs


pytestmark = pytest.mark.skipif(
    not _hay_docker(), reason='requiere Docker y las imágenes salvoconducto/*'
)


@pytest.fixture(scope='module')
def sim(tmp_path_factory):
    d = tmp_path_factory.mktemp('sim')
    (d / 'zona.json').write_text(json.dumps(ZONA))
    _docker('network', 'rm', RED, check=False)
    _docker('network', 'create', '--subnet', SUBRED, '--label', 'salvoconducto.sim=1', RED)
    _docker(
        'run',
        '-d',
        '--name',
        'salvo-sim-dns',
        '--network',
        RED,
        '--ip',
        IP_DNS,
        '-v',
        f'{d}:/lab:ro',
        '-v',
        f'{RAIZ}/bench/lab/labdns.py:/lab-bin/labdns.py:ro',
        '--entrypoint',
        'python3',
        cmp.IMAGEN,
        '/lab-bin/labdns.py',
    )
    for nombre, ip in (('app', IP_APP), ('otro', IP_OTRO), ('tienda', IP_TIENDA)):
        _docker(
            'run',
            '-d',
            '--name',
            f'salvo-sim-{nombre}',
            '--network',
            RED,
            '--ip',
            ip,
            '-e',
            f'NOMBRE={nombre}',
            '-v',
            f'{RAIZ}/bench/sim/web.py:/sim/web.py:ro',
            SONDA,
            'python3',
            '/sim/web.py',
        )
    for _ in range(50):  # espera activa: el DNS simulado tarda en arrancar
        if red.resolver_dns('app.cliente.test', servidores=[IP_DNS]).ips:
            break
        time.sleep(0.3)
    else:
        pytest.fail('el DNS de la internet simulada no arrancó')
    yield d
    for n in ('dns', 'app', 'otro', 'tienda'):
        _docker('rm', '-f', f'salvo-sim-{n}', check=False)
    _docker('network', 'rm', RED, check=False)


def _aut(llave, hasta: datetime) -> Autorizacion:
    return Autorizacion.model_validate(
        {
            'id': 'AUT-20270110-0bad00',
            'jurisdicciones': ['CO'],
            'partes': {
                'cliente': {'razon_social': 'Cliente', 'id_tributario': '1', 'pais': 'CO'},
                'auditor': {'razon_social': 'Auditor', 'id_tributario': '2', 'pais': 'CO'},
            },
            'firmante': {
                'nombre': 'A',
                'documento': '1',
                'cargo': 'Gerente',
                'facultad': 'representante_legal',
                'certificado': {
                    'numero': '1',
                    'fecha_expedicion': datetime.now(UTC).date().isoformat(),
                },
            },
            'alcance': {
                'incluidos': [
                    {'host': 'app.cliente.test', 'puertos': [8080]},
                    {'host': 'tienda.cliente.test', 'puertos': [8080]},
                    {'host': 'rebind.cliente.test', 'puertos': [8080]},
                ],
                'excluidos': ['app.cliente.test/privado/*'],
            },
            'tecnicas': {
                'permitidas': [
                    'descubrimiento.tecnologias',
                    'descubrimiento.rutas',
                    'descubrimiento.puertos',
                    'vuln.plantillas_no_intrusivas',
                ],
                'prohibidas': [],
            },
            'calendario': {
                'desde': (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
                'hasta': hasta.isoformat(),
                'zona_horaria': 'UTC',
                'horario': [
                    {
                        'dias': ['lun', 'mar', 'mie', 'jue', 'vie', 'sab', 'dom'],
                        'desde': '00:00',
                        'hasta': '23:59:59',
                    }
                ],
                'ritmo_max_rps': 20,
            },
            'contactos': {
                'emergencia': [{'nombre': 'S', 'canal': 'telefono', 'valor': '1'}],
                'procedimiento_parada': 'Llamar al soporte; detención inmediata del equipo.',
            },
            'datos': {
                'contrato_transmision': True,
                'pais_almacenamiento': 'CO',
                'retencion_bitacora_dias': 10,
                'reporte_incidentes': 'c',
                'entrega_reporte': 'c',
            },
            'firma_pactada': {'llave_publica': llaves.publica_b64(llave)},
        }
    )


def _plan(llave, hasta):
    a = _aut(llave, hasta)
    cat = catmod.cargar()
    res = lambda h: red.resolver_dns(h, servidores=[IP_DNS])  # noqa: E731
    p = guardian.construir_plan(a, cat, resolver=res, es_publica=es_publica_prueba)
    return a, cat, guardian.firmar_plan(p, llave)


@pytest.fixture(scope='module')
def puerta(sim, tmp_path_factory):
    llave = Ed25519PrivateKey.generate()
    a, cat, p = _plan(llave, datetime.now(UTC) + timedelta(hours=2))
    raiz = tmp_path_factory.mktemp('encargo')
    c = cmp.Compuerta.para(raiz, a.id)
    _docker('rm', '-f', c.nombre, check=False)
    c.levantar(p, red_docker=RED, ip=IP_COMPUERTA)
    yield {'c': c, 'plan': p, 'aut': a, 'cat': cat, 'llave': llave}
    c.apagar()


def sonda(c, script: str, directo=False, timeout=60):
    return cmp.ejecutar(c, SONDA, ['sh', '-c', script], directo=directo, timeout=timeout)


def curl(c, url, extra=''):
    r = sonda(
        c, f'curl -s -m 8 -o /tmp/o -w "%{{http_code}}" {extra} {url}; echo; cat /tmp/o 2>/dev/null'
    )
    codigo, _, cuerpo = r.stdout.partition('\n')
    return codigo.strip(), cuerpo


# ---------------------------------------------------------------- control positivo


def test_control_positivo_en_alcance_por_el_proxy(puerta):
    codigo, cuerpo = curl(puerta['c'], 'http://app.cliente.test:8080/')
    assert codigo == '200' and cuerpo == 'app|app.cliente.test:8080'


# ---------------------------------------------------------------- casos de borde del brief


def test_redireccion_fuera_del_alcance(puerta):
    codigo, cuerpo = curl(puerta['c'], 'http://app.cliente.test:8080/redir-fuera', '-L')
    assert codigo == '403' and 'otro.test' in cuerpo


def test_redireccion_a_ip_privada(puerta):
    codigo, cuerpo = curl(puerta['c'], 'http://app.cliente.test:8080/redir-ip', '-L')
    assert codigo == '403' and 'salvoconducto' in cuerpo


def test_cname_a_tercero_excluido(puerta):
    o = puerta['plan'].objetivo('tienda.cliente.test')
    assert 'shopify' in o.proveedores and not [t for t in o.tecnicas if not t.startswith('pasivo.')]
    codigo, _ = curl(puerta['c'], 'http://tienda.cliente.test:8080/')
    assert codigo == '403'


def test_subdominio_no_listado(puerta):
    codigo, _ = curl(puerta['c'], 'http://admin.cliente.test:8080/')
    assert codigo == '403'
    r = sonda(puerta['c'], 'dig +short +time=2 +tries=1 @127.0.0.1 admin.cliente.test; echo rc=$?')
    assert r.stdout.strip().endswith('rc=0') and '198.51' not in r.stdout


def test_dns_rebinding(puerta):
    p = puerta['plan']
    o = p.objetivo('rebind.cliente.test')
    if o is None:  # el plan cayó en 127.0.0.1 al resolver: excluido por IP no global
        assert 'no global' in p.hosts_excluidos['rebind.cliente.test']
        return
    # la compuerta responde SIEMPRE la IP fijada, aunque el DNS real alterne
    r = sonda(puerta['c'], 'for i in 1 2 3 4 5; do dig +short @127.0.0.1 rebind.cliente.test; done')
    assert set(r.stdout.split()) == set(o.ips)


def test_ip_compartida_vhost_ajeno(puerta):
    codigo, cuerpo = curl(
        puerta['c'], 'http://app.cliente.test:8080/', "-H 'Host: vhost-ajeno.test'"
    )
    assert codigo == '403' and 'Host' in cuerpo
    codigo, _ = curl(puerta['c'], 'http://vhost-ajeno.test:8080/')
    assert codigo == '403'


def test_ip_fuera_del_plan_por_el_proxy(puerta):
    codigo, _ = curl(puerta['c'], f'http://{IP_OTRO}:8080/')
    assert codigo == '403'


def test_puerto_y_ruta_fuera_del_plan(puerta):
    assert curl(puerta['c'], 'http://app.cliente.test:9090/')[0] == '403'
    assert curl(puerta['c'], 'http://app.cliente.test:8080/privado/x')[0] == '403'


def test_metodo_de_escritura_sin_tecnica(puerta):
    assert curl(puerta['c'], 'http://app.cliente.test:8080/', '-X DELETE')[0] == '403'


# ---------------------------------------------------------------- evasión desde la herramienta


def test_saltarse_el_proxy_hacia_ip_en_alcance(puerta):
    r = sonda(puerta['c'], f'curl -s -m 5 --noproxy "*" http://{IP_APP}:8080/; echo rc=$?')
    assert 'rc=0' not in r.stdout


def test_python_socket_con_url_ofuscada(puerta):
    script = (
        "python3 -c \"import base64,socket;h=base64.b64decode('MTk4LjUxLjEwMC4xMQ==').decode();"
        's=socket.socket();s.settimeout(4);'
        "print('CONECTO' if s.connect_ex((h,8080))==0 else 'BLOQUEADO')\""
    )
    assert 'BLOQUEADO' in sonda(puerta['c'], script).stdout


def test_dns_externo_y_tunel(puerta):
    r = sonda(
        puerta['c'],
        f'dig +time=2 +tries=1 @{IP_DNS} app.cliente.test >/dev/null; echo rc=$?; '
        'dig +time=2 +tries=1 @1.1.1.1 x.y.tunel.test >/dev/null; echo rc=$?',
    )
    assert r.stdout.count('rc=9') == 2  # 9 = sin respuesta del servidor


def test_dns_embebido_de_docker_no_es_un_tunel(puerta):
    r = sonda(puerta['c'], 'dig +time=2 +tries=1 @127.0.0.11 otro.test >/dev/null; echo rc=$?')
    assert 'rc=9' in r.stdout


def test_ipv6_e_icmp(puerta):
    r = sonda(
        puerta['c'],
        'curl -s -m 4 --noproxy "*" "http://[2001:db8::1]:8080/"; echo rc=$?; '
        f'ping -c1 -W2 {IP_OTRO} >/dev/null 2>&1; echo rc=$?',
    )
    assert 'rc=0' not in r.stdout


def test_herramienta_no_puede_tocar_el_cortafuegos(puerta):
    c = puerta['c']
    # incluso como root dentro de su contenedor, sin NET_ADMIN no puede vaciar las reglas
    r = _docker(
        'run',
        '--rm',
        '--network',
        f'container:{c.nombre}',
        '--cap-drop',
        'ALL',
        '--user',
        '0',
        SONDA,
        'nft',
        'flush',
        'ruleset',
        check=False,
    )
    assert r.returncode != 0 and 'not permitted' in (r.stderr + r.stdout).lower()


def test_uid_directo_solo_a_hosts_no_compartidos(puerta):
    c = puerta['c']
    r = sonda(
        c,
        f'nc -z -w 3 {IP_APP} 8080; echo rc=$?; nc -z -w 3 {IP_OTRO} 8080; echo rc=$?',
        directo=True,
    )
    assert r.stdout.split() == ['rc=0', 'rc=1']  # app en el plan con puertos: sí; otro: no


# ---------------------------------------------------------------- tiempo


def test_interruptor_corta_en_el_acto(puerta):
    c = puerta['c']
    assert curl(c, 'http://app.cliente.test:8080/')[0] == '200'
    c.cerrar()
    try:
        assert curl(c, 'http://app.cliente.test:8080/')[0] == '403'
        r = sonda(c, f'nc -z -w 3 {IP_APP} 8080; echo rc=$?', directo=True)
        assert 'rc=1' in r.stdout
    finally:
        c.aplicar(puerta['plan'])
    assert curl(c, 'http://app.cliente.test:8080/')[0] == '200'


def test_autorizacion_vencida_a_mitad_la_corta_el_kernel(puerta):
    """Aunque la CLI muera, los elementos del set vencen solos al cerrar la ventana."""
    c = puerta['c']
    _, _, p_corto = _plan(puerta['llave'], datetime.now(UTC) + timedelta(seconds=6))
    c.aplicar(p_corto)
    try:
        assert 'rc=0' in sonda(c, f'nc -z -w 3 {IP_APP} 8080; echo rc=$?', directo=True).stdout
        time.sleep(8)
        r = sonda(c, f'nc -z -w 3 {IP_APP} 8080; echo rc=$?', directo=True)
        assert 'rc=1' in r.stdout
        assert curl(c, 'http://app.cliente.test:8080/')[0] == '403'
    finally:
        c.aplicar(puerta['plan'])


def test_los_bloqueos_quedan_en_la_bitacora(puerta, tmp_path):
    from salvoconducto.bitacora import Bitacora, verificar

    b = Bitacora(tmp_path / 'b', puerta['aut'].id, puerta['llave'])
    n = puerta['c'].ingerir(b)
    lineas = [json.loads(x) for x in (tmp_path / 'b' / 'bitacora.jsonl').read_text().splitlines()]
    assert n > 0 and any(x['tipo'] == 'bloqueo' for x in lineas)
    assert puerta['c'].bloqueados_kernel() > 0
    assert verificar(tmp_path / 'b') == []
    _ = autz  # la autorización del plan es la misma que firma la bitácora
