import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from salvoconducto import bitacora as bit
from salvoconducto import cierre
from salvoconducto.encargo import Encargo
from salvoconducto.evidencia import Boveda
from salvoconducto.llaves import publica_b64

AUTH = 'AUT-20270110-abcdef'


@pytest.fixture
def encargo(tmp_path):
    e = Encargo(tmp_path / 'encargos' / AUTH)
    e.crear()
    llave = Ed25519PrivateKey.generate()
    b = bit.Bitacora(e.bitacora, AUTH, llave)
    b.anotar('evento', nota='inicio')
    boveda = Boveda(e.evidencia, AUTH, dir_llave=tmp_path / 'llaves')
    pieza = boveda.guardar('respuesta.json', '{"ok": true}')
    return e, b, publica_b64(llave), boveda, pieza


def test_cierre_destruye_la_llave_y_deja_constancia(encargo):
    e, b, pub, boveda, pieza = encargo
    sellados = []
    r = cierre.cerrar(e, b, pub, boveda, sellar=sellados.append)
    assert r.llave_destruida and r.piezas_ilegibles == 1
    assert not boveda.ruta_llave.exists()
    with pytest.raises(FileNotFoundError):
        boveda.leer(pieza.archivo)
    assert sellados and sellados[0]['seq'] == r.punto_de_control['seq']
    assert bit.verificar(e.bitacora, pub) == []
    texto = (e.bitacora / 'bitacora.jsonl').read_text('utf-8')
    assert 'llave de evidencia destruida' in texto
    assert cierre.cerrado(e)['paquete_sha256'] == r.paquete_sha256


def test_no_cierra_dos_veces_ni_con_bitacora_rota(encargo):
    e, b, pub, boveda, _ = encargo
    archivo = e.bitacora / 'bitacora.jsonl'
    original = archivo.read_text('utf-8')
    archivo.write_text(original.replace('inicio', 'inicia'), 'utf-8')
    with pytest.raises(cierre.CierreError, match='no está íntegra'):
        cierre.cerrar(e, b, pub, boveda)
    assert boveda.ruta_llave.exists()  # no tocó la llave
    archivo.write_text(original, 'utf-8')
    cierre.cerrar(e, b, pub, boveda)
    with pytest.raises(cierre.CierreError, match='ya está cerrado'):
        cierre.cerrar(e, b, pub, boveda)
