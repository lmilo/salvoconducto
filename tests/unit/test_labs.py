"""Laboratorios declarados en bench/<nombre>/: se cargan, sus imágenes están fijadas por
digest, solo el frente entra a la red del laboratorio y cada clave sirve para el benchmark.
Sin Docker: el arranque y la preparación se prueban con un `docker` falso."""

import ipaddress
import json
import re
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

from salvoconducto import bench, lab
from salvoconducto.catalogo import catalogo
from salvoconducto.hallazgos import Hallazgo

BENCH = Path(__file__).resolve().parents[2] / 'bench'
LABS = lab.labs()
DIGEST = re.compile(r'@sha256:[0-9a-f]{64}$')
CON_COMPOSE = sorted(n for n, lb in LABS.items() if lb.get('compose'))
CON_CLAVE = sorted(n for n in LABS if (BENCH / n / 'clave.yml').exists())


def _compose(nombre: str) -> dict:
    lb = LABS[nombre]
    return yaml.safe_load((lb['dir'] / lb['compose']).read_text(encoding='utf-8'))


def test_estan_los_laboratorios_de_m4():
    assert {'juice-shop', 'dvwa', 'crapi'} <= set(LABS)
    assert {'dvwa', 'crapi'} <= set(CON_COMPOSE)
    assert {'juice-shop', 'dvwa', 'crapi'} <= set(CON_CLAVE)


@pytest.mark.parametrize('nombre', sorted(LABS))
def test_lab_yml_completo(nombre):
    lb = LABS[nombre]
    assert lb['host'].endswith('.' + lab.DOMINIO)
    assert ipaddress.ip_address(lb['ip']) in ipaddress.ip_network(lab.SUBRED)
    assert lb['ip'] not in (lab.IP_DNS, lab.IP_COMPUERTA)
    assert isinstance(lb['puerto'], int) and lb['licencia']
    assert sum(k in lb for k in ('imagen', 'compose', 'construir')) == 1
    if 'imagen' in lb:
        assert DIGEST.search(lb['imagen']), lb['imagen']
    if lb.get('preparar'):
        assert (lb['dir'] / lb['preparar']).is_file()


def test_ips_y_hosts_no_se_repiten():
    ips = [lb['ip'] for lb in LABS.values()]
    hosts = [lb['host'] for lb in LABS.values()]
    assert len(set(ips)) == len(ips) and len(set(hosts)) == len(hosts)


@pytest.mark.parametrize('nombre', CON_COMPOSE)
def test_compose_imagenes_fijadas_por_digest(nombre):
    for servicio, s in _compose(nombre)['services'].items():
        assert 'build' not in s, servicio
        assert DIGEST.search(s['image']), f'{servicio}: {s["image"]}'


@pytest.mark.parametrize('nombre', CON_COMPOSE)
def test_compose_solo_el_frente_en_salvo_lab(nombre):
    c = _compose(nombre)
    frentes = [
        s for s in c['services'].values() if s.get('container_name') == f'salvo-lab-{nombre}'
    ]
    assert len(frentes) == 1
    frente = frentes[0]
    assert frente['labels'][lab.ETIQUETA] == nombre
    assert frente['networks']['salvo-lab'] == {'ipv4_address': '${SALVO_LAB_IP}'}
    assert c['networks']['salvo-lab'] == {'name': '${SALVO_LAB_RED}', 'external': True}
    for servicio, s in c['services'].items():
        assert 'ports' not in s, f'{servicio} publica puertos al host'
        if s is frente:
            continue
        assert 'container_name' not in s, servicio  # con prefijo del proyecto: sin choques
        assert 'salvo-lab' not in s.get('networks', []), f'{servicio} entró al alcance'
        assert s.get('networks'), f'{servicio} caería en la red por defecto'
    internas = {n: r for n, r in c['networks'].items() if n != 'salvo-lab'}
    assert internas and all(r.get('internal') is True for r in internas.values())
    for r in internas.values():
        for sub in r['ipam']['config']:
            assert not ipaddress.ip_network(sub['subnet']).overlaps(
                ipaddress.ip_network(lab.SUBRED)
            )


@pytest.mark.parametrize(
    'nombre', sorted(n for n in LABS if (BENCH / n / 'autorizacion.ejemplo.yml').exists())
)
def test_autorizacion_de_ejemplo_coincide_con_el_lab(nombre):
    lb = LABS[nombre]
    a = yaml.safe_load((BENCH / nombre / 'autorizacion.ejemplo.yml').read_text('utf-8'))
    incluidos = a['alcance']['incluidos']
    assert [(x['host'], x['puertos'], x['entorno']) for x in incluidos] == [
        (lb['host'], [lb['puerto']] + ([lb['tls']] if lb.get('tls') else []), 'laboratorio')
    ]
    tecnicas = catalogo().tecnicas
    assert all(t in tecnicas for t in a['tecnicas']['permitidas'])
    # Una N5 solo puede estar si tiene ejecutor (nunca las de capacidad ofensiva pura).
    assert all(tecnicas[t].nivel <= 4 or tecnicas[t].ejecutor for t in a['tecnicas']['permitidas'])
    for c in a.get('cuentas_prueba', []):
        assert c['host'] == lb['host']
        assert c['usuario_env'].startswith('SALVO_LAB_') and c['clave_env'].startswith('SALVO_LAB_')


@pytest.mark.parametrize('nombre', CON_CLAVE)
def test_clave_valida_para_bench(nombre):
    clave = bench.cargar_clave(BENCH / nombre / 'clave.yml')
    a = yaml.safe_load((BENCH / nombre / 'autorizacion.ejemplo.yml').read_text('utf-8'))
    permitidas = set(a['tecnicas']['permitidas'])
    tecnicas = catalogo().tecnicas
    assert clave['version'] == 1
    assert 0 < len(clave['retos']) <= clave['total_retos']
    for reto, c in clave['retos'].items():
        assert set(c) <= {'tecnicas', 'url', 'titulo', 'regla', 'superficie'}, reto
        assert c['tecnicas'] and all(t in tecnicas for t in c['tecnicas']), reto
        assert permitidas & set(c['tecnicas']), f'{reto}: ninguna técnica autorizada lo detecta'
        patrones = [p for k in ('url', 'titulo', 'regla', 'superficie') for p in c.get(k, [])]
        assert patrones, reto
        for p in patrones:
            re.compile(p)
    vacio = bench.evaluar(nombre, clave, [], {})
    assert vacio.recall == 0 and vacio.no_detectados == sorted(clave['retos'])


def _h(tecnica, url=None, titulo='x', host='h'):
    return Hallazgo(
        tecnica=tecnica, herramienta='x', host=host, url=url, titulo=titulo, severidad='media'
    )


def test_clave_crapi_reconoce_las_pruebas_idor():
    clave = bench.cargar_clave(BENCH / 'crapi/clave.yml')
    base = 'http://crapi.lab.test/'
    hs = [
        _h(
            'authz.idor',
            base + 'identity/api/v2/vehicle/5f1b2c3d-0000-4000-8000-000000000000/location',
        ),
        _h('authz.idor', base + 'workshop/api/mechanic/mechanic_report?report_id=7'),
        _h('authz.idor', base + 'workshop/api/shop/orders/3', 'Orden ajena sin autenticación'),
        _h('vuln.dast_pasivo', base + 'workshop/api/shop/orders/3'),  # otra técnica: no cuenta
    ]
    r = bench.evaluar('crapi', clave, hs, {})
    assert {'bola_ubicacion_vehiculo', 'bola_reporte_mecanico', 'sin_autenticacion'} <= set(
        r.detectados
    )
    assert r.hallazgos_con_reto == 3 and r.hallazgos_evaluados == 4


def test_clave_dvwa_reconoce_lo_expuesto():
    clave = bench.cargar_clave(BENCH / 'dvwa/clave.yml')
    base = 'http://dvwa.lab.test/'
    hs = [
        _h('descubrimiento.rutas', base + 'phpinfo.php'),
        _h('descubrimiento.rutas', base + 'config/'),
    ]
    r = bench.evaluar('dvwa', clave, hs, {})
    assert 'phpinfo' in r.detectados and 'listado_config' in r.detectados


# ---------------------------------------------------------------- preparar y cuentas


@pytest.fixture
def datos_lab(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path))
    return tmp_path


def test_cuentas_ida_y_vuelta(datos_lab):
    lab._guardar_cuentas('x', {'SALVO_LAB_X_USUARIO': 'a@b.c', 'SALVO_LAB_X_CLAVE': "c'l a$ve!"})
    p = lab.ruta_cuentas('x')
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert lab.cuentas('x') == {'SALVO_LAB_X_USUARIO': 'a@b.c', 'SALVO_LAB_X_CLAVE': "c'l a$ve!"}
    # El archivo se puede `source` en una shell sin ejecutar nada de la clave.
    out = subprocess.run(
        ['bash', '-c', f'set -a; . {p}; printf %s "$SALVO_LAB_X_CLAVE"'],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    assert out.stdout == "c'l a$ve!"
    entorno = {'SALVO_LAB_X_USUARIO': 'el-del-operador'}
    assert sorted(lab.cargar_cuentas('x', entorno)) == ['SALVO_LAB_X_CLAVE', 'SALVO_LAB_X_USUARIO']
    assert entorno['SALVO_LAB_X_USUARIO'] == 'el-del-operador'  # lo exportado manda
    assert lab.cuentas('no-existe') == {}


@pytest.mark.parametrize('malo', [{'PATH': '/tmp'}, {'SALVO_LAB_X': 'a\nb'}, {'SALVO_LAB_X': 3}])
def test_cuentas_rechaza_variables_raras(datos_lab, malo):
    with pytest.raises(ValueError):
        lab._guardar_cuentas('x', malo)


def test_preparar_corre_aislado_en_la_red_del_lab(datos_lab, monkeypatch):
    llamadas = []

    def docker(*args, check=True):
        llamadas.append(args)
        salida = 'ruido\n' + json.dumps({'SALVO_LAB_Y_USUARIO': 'u', 'SALVO_LAB_Y_CLAVE': 'k'})
        return subprocess.CompletedProcess(args, 0, salida + '\n', 'log del arnés')

    monkeypatch.setattr(lab, '_docker', docker)
    lb = {'dir': BENCH / 'crapi', 'preparar': 'preparar.py', 'ip': '192.0.2.20', 'puerto': 80}
    lab._preparar(lb, 'y')
    (args,) = llamadas
    a = ' '.join(args)
    assert args[:2] == ('run', '--rm')
    for esperado in (
        f'--network {lab.RED}', '--cap-drop ALL', '--read-only', '--user 2000:2000',
        'SALVO_LAB_URL=http://192.0.2.20:80', 'preparar.py:/lab-bin/preparar.py:ro',
    ):  # fmt: skip
        assert esperado in a
    assert '--privileged' not in a and '-p' not in args
    assert lab.cuentas('y') == {'SALVO_LAB_Y_USUARIO': 'u', 'SALVO_LAB_Y_CLAVE': 'k'}


def test_preparar_fallido_no_deja_cuentas(datos_lab, monkeypatch):
    monkeypatch.setattr(
        lab, '_docker', lambda *a, check=True: subprocess.CompletedProcess(a, 1, '', 'falló X')
    )
    lb = {'dir': BENCH / 'dvwa', 'preparar': 'preparar.py', 'ip': '192.0.2.30', 'puerto': 80}
    with pytest.raises(RuntimeError, match='falló X'):
        lab._preparar(lb, 'z')
    assert not lab.ruta_cuentas('z').exists()


def test_arriba_prepara_solo_un_lab_nuevo(datos_lab, monkeypatch):
    preparados = []
    monkeypatch.setattr(lab, 'asegurar_red', lambda: None)
    monkeypatch.setattr(lab, '_dns_arriba', lambda: None)
    monkeypatch.setattr(lab, '_compose', lambda *a, **k: None)
    monkeypatch.setattr(lab, '_preparar', lambda lb, n: preparados.append(n))
    monkeypatch.setattr(lab, '_existe', lambda c: False)
    lab.arriba('dvwa')
    monkeypatch.setattr(lab, '_existe', lambda c: True)
    lab.arriba('dvwa')
    assert preparados == ['dvwa']


# ---------------------------------------------------------------- hallazgos del agente


@pytest.mark.parametrize(
    ('etiqueta', 'esperada'),
    [('alta', 'alta'), ('Media', 'media'), ('crítica', 'critica'), ('high', 'alta'), ('x', 'info')],
)
def test_severidad_en_espanol_no_cae_a_info(etiqueta, esperada):
    # Con crAPI, `hallazgos agregar --severidad alta` dejaba los BOLA en info y la cobertura
    # marcaba authz.objetos como «cumple» con cinco fallas verificadas.
    from salvoconducto.hallazgos import severidad_de

    assert severidad_de(etiqueta) == esperada


def test_bola_del_agente_hace_fallar_el_control(tmp_path):
    from salvoconducto import cobertura as cob
    from salvoconducto.hallazgos import Almacen, severidad_de

    alm = Almacen(tmp_path / 'hallazgos.json')
    h = Hallazgo(
        tecnica='authz.idor', herramienta='agente', origen='agente', host='crapi.lab.test',
        titulo='BOLA', severidad_herramienta=severidad_de('alta'), estado='verificado',
    )  # fmt: skip
    alm.agregar([h])
    (guardado,) = alm.cargar()
    assert guardado.severidad == 'alta'

    class Obj:
        host, tecnicas, excluidas = 'crapi.lab.test', ['authz.idor'], {}

    class Plan:
        objetivos = [Obj()]

    filas = cob.matriz(Plan(), [{'tecnica': 'authz.idor', 'ok': True}], [guardado], {})
    (fila,) = [f for f in filas if 'authz.idor' in f.control.tecnicas]
    assert fila.estado == 'falla'


def test_certificado_del_lab_lo_firma_la_ca_del_lab(tmp_path, monkeypatch):
    from cryptography import x509

    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path))
    ca_p = lab.ca_lab()
    assert lab.ca_lab() == ca_p  # se reusa, no se regenera
    assert stat.S_IMODE((ca_p.parent / 'ca.key').stat().st_mode) == 0o600
    d = lab.certificado_lab('sembrada.lab.test')
    ca = x509.load_pem_x509_certificate(ca_p.read_bytes())
    cert = x509.load_pem_x509_certificate((d / 'cert.pem').read_bytes())
    cert.verify_directly_issued_by(ca)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ['sembrada.lab.test']
