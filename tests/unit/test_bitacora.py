import json
import subprocess
import sys
import zipfile

from salvoconducto import bitacora as bit
from salvoconducto import llaves


def _llena(tmp_path, llave, n=5):
    b = bit.Bitacora(tmp_path / 'b', 'AUT-20270110-abcdef', llave)
    for i in range(n):
        b.anotar(
            'accion',
            objetivo='app.cliente.test',
            tecnica='vuln.x',
            argv=['x', str(i)],
            rps=1.5,
            nota='ñandú',
        )
    b.anotar('bloqueo', objetivo='otro.test', tecnica='vuln.x', motivo_bloqueo='fuera de alcance')
    b.punto_de_control('cierre')
    return b


def test_cadena_integra(tmp_path, llave):
    b = _llena(tmp_path, llave)
    assert bit.verificar(b.carpeta, llaves.publica_b64(llave)) == []


def test_detecta_edicion_borrado_y_reordenamiento(tmp_path, llave):
    b = _llena(tmp_path, llave)
    lineas = b.archivo.read_text(encoding='utf-8').splitlines()
    for alterar in (
        lambda ls: [ls[0].replace('app.cliente', 'xpp.cliente'), *ls[1:]],
        lambda ls: ls[:2] + ls[3:],
        lambda ls: [ls[1], ls[0], *ls[2:]],
    ):
        b.archivo.write_text('\n'.join(alterar(list(lineas))) + '\n', encoding='utf-8')
        assert bit.verificar(b.carpeta), 'debió detectar la alteración'


def test_detecta_entrada_reescrita_con_hash_recalculado(tmp_path, llave):
    """Quien reescribe una entrada y recalcula toda la cadena no puede rehacer la firma."""
    b = _llena(tmp_path, llave)
    entradas = [json.loads(x) for x in b.archivo.read_text(encoding='utf-8').splitlines()]
    prev = bit.GENESIS
    for e in entradas:
        e.pop('hash')
        e['prev'] = prev
        if e['seq'] == 2:
            e['objetivo'] = 'otro.test'
        e['hash'] = bit._hash(e)
        prev = e['hash']
    b.archivo.write_text(
        ''.join(json.dumps(e, ensure_ascii=False) + '\n' for e in entradas), encoding='utf-8'
    )
    assert any('head_hash' in p for p in bit.verificar(b.carpeta))


def test_otra_llave(tmp_path, llave):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    b = _llena(tmp_path, llave)
    otra = llaves.publica_b64(Ed25519PrivateKey.generate())
    assert any('otra llave' in p for p in bit.verificar(b.carpeta, otra))


def test_paquete_se_verifica_sin_dependencias(tmp_path, llave):
    b = _llena(tmp_path, llave)
    z = bit.exportar(b.carpeta, tmp_path / 'p.zip', llaves.publica_b64(llave))
    dest = tmp_path / 'paquete'
    zipfile.ZipFile(z).extractall(dest)
    # -I: modo aislado, sin site-packages: prueba que verificar.py solo usa stdlib
    r = subprocess.run(
        [sys.executable, '-I', str(dest / 'verificar.py'), str(dest)],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'INTEGRA' in r.stdout
    linea = (dest / 'bitacora.jsonl').read_text(encoding='utf-8').splitlines()
    linea[1] = linea[1].replace('"x","1"', '"x","9"')
    (dest / 'bitacora.jsonl').write_text('\n'.join(linea) + '\n', encoding='utf-8')
    r = subprocess.run(
        [sys.executable, '-I', str(dest / 'verificar.py'), str(dest)],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 1 and 'NO INTEGRA' in r.stdout
