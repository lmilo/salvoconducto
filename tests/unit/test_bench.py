"""Benchmark: recall sobre la clave de retos detectables y precisión, sin Docker."""

from pathlib import Path

from salvoconducto import bench
from salvoconducto.hallazgos import Hallazgo

CLAVE = bench.cargar_clave(Path(__file__).resolve().parents[2] / 'bench/juice-shop/clave.yml')


def _h(id_, tecnica, titulo, url=None, sev='media', estado='sin_verificar'):
    return Hallazgo(
        id=id_, tecnica=tecnica, herramienta='x', host='juice.lab.test', titulo=titulo,
        url=url, severidad=sev, estado=estado,
    )  # fmt: skip


def test_clave_coherente():
    assert CLAVE['total_retos'] == 118
    for reto, c in CLAVE['retos'].items():
        assert c['tecnicas'], reto
        assert any(k in c for k in ('url', 'titulo', 'regla', 'superficie')), reto


def test_recall_precision_y_superficie():
    hs = [
        _h('H-1', 'descubrimiento.rutas', 'Ruta sensible', 'http://juice.lab.test:3000/ftp', 'baja', 'verificado'),
        _h('H-2', 'vuln.plantillas_no_intrusivas', 'Prometheus metrics', 'http://juice.lab.test:3000/metrics'),
        _h('H-3', 'vuln.dast_pasivo', 'CSP Header Not Set', 'http://juice.lab.test:3000/'),
        _h('H-4', 'descubrimiento.rutas', 'x', 'http://juice.lab.test:3000/support/logs', estado='descartado'),
        _h('H-5', 'vuln.dast_pasivo', 'Información', sev='info'),
    ]  # fmt: skip
    sup = {'juice.lab.test:3000': {'urls': ['http://juice.lab.test:3000/#/score-board']}}
    r = bench.evaluar('juice-shop', CLAVE, hs, sup, tokens=1000)
    assert set(r.detectados) == {
        'directoryListingChallenge',
        'exposedMetricsChallenge',
        'scoreBoardChallenge',
    }
    assert 'accessLogDisclosureChallenge' in r.no_detectados  # el descartado no cuenta
    assert (r.hallazgos_con_reto, r.hallazgos_evaluados) == (2, 3)
    assert r.precision_verificada == 1.0
    assert r.a_dict()['recall'] == round(3 / len(CLAVE['retos']), 3)
