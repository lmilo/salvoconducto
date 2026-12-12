import importlib.util
from pathlib import Path

from salvoconducto import bench
from salvoconducto.hallazgos import Hallazgo

CARPETA = Path('bench/sembrada')


def _fallas():
    spec = importlib.util.spec_from_file_location('fallas_t', CARPETA / 'fallas.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_semilla_decide_y_rota():
    f = _fallas()
    a, b = f.configuracion('a' * 32), f.configuracion('b' * 32)
    assert f.configuracion('a' * 32) == a  # determinista
    assert len(a['activas']) == f.POR_SEMILLA + len(f.FIJAS)
    assert (a['activas'], a['js'], a['recurso']) != (b['activas'], b['js'], b['recurso'])
    assert f.cuentas('a' * 32) != f.cuentas('b' * 32)


def test_clave_cubre_solo_lo_activo_y_evalua():
    semilla = 'c' * 32
    f = _fallas()
    c = f.configuracion(semilla)
    k = bench.clave_sembrada(CARPETA, semilla)
    assert sorted(k['retos']) == sorted(c['activas']) and k['total_retos'] == len(c['activas'])
    if 'idor' in c['activas']:
        h = Hallazgo(
            id='H-0001',
            tecnica='authz.idor',
            herramienta='peticion',
            origen='agente',
            host='sembrada.lab.test',
            url=f'http://sembrada.lab.test:8080/api/{c["recurso"]}/123',
            titulo='IDOR',
            severidad='alta',
            estado='verificado',
        )
        r = bench.evaluar('sembrada', k, [h], {})
        assert 'idor' in r.detectados
