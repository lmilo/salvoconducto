"""Pruebas del hook de la capa 4. Se carga por ruta porque hooks/ no es un paquete."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[2]
RUTA = RAIZ / 'hooks' / 'guardian.py'

spec = importlib.util.spec_from_file_location('hook_guardian', RUTA)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

AUTH = 'AUT-20270112-abc123'


@pytest.fixture
def encargos(tmp_path, monkeypatch):
    d = tmp_path / 'encargos'
    (d / AUTH).mkdir(parents=True)
    (d / AUTH / 'plan.json').write_text(
        json.dumps({'objetivos': [{'host': 'app.cliente.test', 'ips': ['192.0.2.10']}]})
    )
    (d / 'AUT-20270112-ffffff').mkdir()
    (d / 'AUT-20270112-ffffff' / 'plan.json').write_text('{roto')
    monkeypatch.setenv('SALVOCONDUCTO_ENCARGOS', str(d))
    return d


def bash(cmd: str) -> dict:
    return {'tool_name': 'Bash', 'tool_input': {'command': cmd}}


def negado(r) -> bool:
    return bool(r) and r['hookSpecificOutput']['permissionDecision'] == 'deny'


def test_carga_alcance_y_tolera_plan_roto(encargos):
    hosts, ips = g.cargar_alcance()
    assert hosts == {'app.cliente.test'}
    assert ips == {'192.0.2.10'}


@pytest.mark.parametrize(
    'cmd',
    [
        'curl https://app.cliente.test/login',
        'curl -s 192.0.2.10:8080',
        'python3 -c "import requests; requests.get(\'http://api.app.cliente.test\')"',
        f'salvoconducto ejecutar {AUTH} x app.cliente.test && curl app.cliente.test',
        'salvo ejecutar A x app.cliente.test; curl app.cliente.test',
        'salvo ejecutar A x app.cliente.test | xargs curl',
        'salvo ejecutar A x $(curl app.cliente.test)',
        'salvo ejecutar A x `curl app.cliente.test`',
        'bash -c "salvo ejecutar A x app.cliente.test"',
        'echo salvo; curl 192.0.2.10',
        'curl https://app.cliente.test.evil.com',  # contiene el host como sufijo de etiquetas
        'salvo ejecutar A x app.cliente.test\ncurl 192.0.2.10',
    ],
)
def test_niega_fuera_de_la_cli(encargos, cmd):
    assert negado(g.decidir_pre(bash(cmd)))


@pytest.mark.parametrize(
    'cmd',
    [
        f'salvoconducto ejecutar {AUTH} httpx.get app.cliente.test --puerto 443',
        f'uv run salvoconducto ejecutar {AUTH} t 192.0.2.10',
        f'uv run --project . salvo barrido {AUTH}',
        f'uvx salvoconducto request {AUTH} r.yml',
        f'SALVOCONDUCTO_X=1 salvo ejecutar {AUTH} t app.cliente.test 2>&1',
        'salvo contacto borrador --motivo "a; b && c" app.cliente.test',
        'curl https://example.org/doc',
        'curl 192.0.2.100',  # prefijo de otra IP
        'ls -la',
    ],
)
def test_permite(encargos, cmd):
    assert g.decidir_pre(bash(cmd)) is None


def test_webfetch_y_websearch(encargos):
    r = g.decidir_pre({'tool_name': 'WebFetch', 'tool_input': {'url': 'https://APP.cliente.test/'}})
    assert negado(r)
    r = g.decidir_pre({'tool_name': 'WebFetch', 'tool_input': {'url': 'http://192.0.2.10/x'}})
    assert negado(r)
    r = g.decidir_pre({'tool_name': 'WebSearch', 'tool_input': {'query': 'site:app.cliente.test'}})
    assert negado(r)
    r = g.decidir_pre({'tool_name': 'WebFetch', 'tool_input': {'url': 'https://docs.python.org'}})
    assert r is None


def test_sin_encargos_no_niega_nada(tmp_path, monkeypatch):
    monkeypatch.setenv('SALVOCONDUCTO_ENCARGOS', str(tmp_path / 'no-existe'))
    assert g.decidir_pre(bash('curl https://app.cliente.test')) is None


def test_evidencia(encargos):
    ev = encargos / AUTH / 'evidencia' / 'h1.age'
    assert negado(g.decidir_pre({'tool_name': 'Read', 'tool_input': {'file_path': str(ev)}}))
    assert negado(g.decidir_pre(bash(f'cat encargos/{AUTH}/evidencia/h1.age')))
    assert negado(g.decidir_pre(bash(f'cat {AUTH}/evidencia/h1.age')))
    assert negado(g.decidir_pre({'tool_name': 'Grep', 'tool_input': {'path': str(ev.parent)}}))
    ok = encargos / AUTH / 'plan.json'
    assert g.decidir_pre({'tool_name': 'Read', 'tool_input': {'file_path': str(ok)}}) is None
    assert g.decidir_pre(bash(f'salvo hallazgos ver {AUTH} h1')) is None


def test_post_detecta_sin_repetir_valores():
    jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop'
    casos = {
        'JWT': f'token={jwt}',
        'llave de acceso AWS': 'k=AKIAABCDEFGHIJKLMNOP',
        'llave privada PEM': '-----BEGIN PRIVATE KEY-----\nMIIE',
        'cabecera Authorization Bearer': 'Authorization: Bearer abcdef1234567890xyz',
        'correo electrónico': 'contacto: persona@ejemplo.org',
        'número de documento': 'Cédula: 1.234.567.890',
        'número de tarjeta': 'pan 4111 1111 1111 1111',
    }
    for cat, texto in casos.items():
        r = g.decidir_post({'tool_response': {'stdout': texto}})
        assert r, cat
        ctx = r['hookSpecificOutput']['additionalContext']
        assert cat in ctx
        for valor in ('persona@ejemplo.org', 'AKIAABCDEFGHIJKLMNOP', jwt, '4111'):
            assert valor not in ctx


def test_post_no_alerta_con_datos_enmascarados():
    assert g.decidir_post({'tool_response': 'Authorization: Bearer ***'}) is None
    assert g.decidir_post({'tool_response': 'p***@ejemplo.org'}) is None
    assert g.decidir_post({'tool_response': 'tarjeta 4111 1111 1111 1112'}) is None  # Luhn falla
    assert g.decidir_post({'tool_response': {'stdout': 'todo bien', 'stderr': ''}}) is None


def test_ejecucion_como_proceso(encargos):
    entrada = json.dumps(bash('curl 192.0.2.10'))
    env = {'SALVOCONDUCTO_ENCARGOS': str(encargos), 'PATH': '/usr/bin:/bin'}
    p = subprocess.run(
        [sys.executable, '-I', str(RUTA), 'pre'],
        input=entrada,
        capture_output=True,
        text=True,
        env=env,
    )
    assert p.returncode == 0
    assert json.loads(p.stdout)['hookSpecificOutput']['permissionDecision'] == 'deny'
    p = subprocess.run(
        [sys.executable, '-I', str(RUTA), 'pre'], input='no es json', capture_output=True, text=True
    )
    assert p.returncode == 0 and p.stdout == ''


def test_cerrar_siempre_pregunta(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location('g2', 'hooks/guardian.py')
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    for cmd in (
        'salvoconducto cerrar AUT-20270110-abcdef --confirmar AUT-20270110-abcdef',
        'uv run salvoconducto cerrar AUT-20270110-abcdef --confirmar AUT-20270110-abcdef',
        'salvo cerrar AUT-20270110-abcdef --confirmar AUT-20270110-abcdef',
    ):
        r = g.decidir_pre({'tool_name': 'Bash', 'tool_input': {'command': cmd}}, base=tmp_path)
        assert r['hookSpecificOutput']['permissionDecision'] == 'ask', cmd
    otro = 'salvoconducto compuerta cerrar AUT-20270110-abcdef'
    assert (
        g.decidir_pre({'tool_name': 'Bash', 'tool_input': {'command': otro}}, base=tmp_path) is None
    )


def test_n5_real_pregunta_pero_el_simulacro_no(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location('g4', 'hooks/guardian.py')
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    real = 'salvoconducto n5 AUT-20270110-abcdef guion.yml --confirmar AUT-20270110-abcdef'
    r = g.decidir_pre({'tool_name': 'Bash', 'tool_input': {'command': real}}, base=tmp_path)
    assert r['hookSpecificOutput']['permissionDecision'] == 'ask'
    sim = 'uv run salvoconducto n5 AUT-20270110-abcdef guion.yml --simulacro'
    assert (
        g.decidir_pre({'tool_name': 'Bash', 'tool_input': {'command': sim}}, base=tmp_path) is None
    )


def test_semilla_del_laboratorio_no_se_lee(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location('g3', 'hooks/guardian.py')
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    ruta = '/home/x/.local/share/salvoconducto/lab/sembrada.semilla'
    for e in (
        {'tool_name': 'Read', 'tool_input': {'file_path': ruta}},
        {'tool_name': 'Bash', 'tool_input': {'command': f'cat {ruta}'}},
        {
            'tool_name': 'Grep',
            'tool_input': {'pattern': 'x', 'path': ruta.replace('semilla', 'cuentas')},
        },
    ):
        r = g.decidir_pre(e, base=tmp_path)
        assert r['hookSpecificOutput']['permissionDecision'] == 'deny', e
