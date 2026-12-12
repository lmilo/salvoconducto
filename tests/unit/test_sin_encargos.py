from __future__ import annotations

import importlib.util
from pathlib import Path

RUTA = Path(__file__).resolve().parents[2] / 'scripts' / 'sin_encargos.py'
spec = importlib.util.spec_from_file_location('sin_encargos', RUTA)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def test_detecta_encargos():
    malas = m.sospechosos(
        [
            'AUT-20270112-abc123/algo.txt',
            'datos/AUT-20270112-abc123',
            'x/autorizacion.yml',
            'x/plan.json',
            'y/control.yml',
            'a/bitacora/0001.json',
            'a/evidencia/h.age',
            'encargos/AUT-20270112-abc123/plan.json',
            'prospectos/ejemplo.com/pasivo.json',
        ]
    )
    assert len(malas) == 9


def test_ignora_bench_y_codigo_normal():
    assert (
        m.sospechosos(
            [
                'bench/juice-shop/autorizacion.yml',
                'bench/lab/plan.json',
                'src/salvoconducto/bitacora.py',
                'tests/unit/test_bitacora.py',
                'bench/juice-shop/autorizacion.ejemplo.yml',
                'AUT-2027-abc/x',
                'README.md',
            ]
        )
        == []
    )


def test_el_arbol_actual_esta_limpio():
    assert m.main() == 0
