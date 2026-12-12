"""N5 con ejecutor: la doble puerta, la fuerza bruta que para al primer acierto sin mostrar
la clave, y la escritura reversible. La compuerta (`pet.ejecutar`) va monkeypatcheada: aquí
se prueba la lógica N5, no el contenedor."""

from types import SimpleNamespace

import pytest
from conftest import _t

from salvoconducto import n5
from salvoconducto import peticiones as pet
from salvoconducto.catalogo import Catalogo
from salvoconducto.models import CuentaPrueba


def _motor(monkeypatch, respuestas, permitidas=('auth.fuerza_bruta', 'explotacion.escritura')):
    cat = Catalogo()
    cat.tecnicas['auth.fuerza_bruta'] = _t('auth.fuerza_bruta', 5, 'A', 'medio')
    cat.tecnicas['explotacion.escritura'] = _t('explotacion.escritura', 5, 'A', 'medio')
    cuentas = [
        CuentaPrueba(
            rol='beto',
            host='sembrada.lab.test',
            usuario_env='SALVO_BETO_USUARIO',
            clave_env='SALVO_BETO_CLAVE',
        )
    ]
    anotaciones = []
    m = SimpleNamespace(
        cat=cat,
        a=SimpleNamespace(
            tecnicas=SimpleNamespace(permitidas=list(permitidas)), cuentas_prueba=cuentas
        ),
        plan=SimpleNamespace(ritmo_max_rps=100.0),
        control=None,
        boveda=None,
        c=SimpleNamespace(corriendo=lambda: True, aplicar=lambda p: None, ingerir=lambda b: None),
        b=SimpleNamespace(anotar=lambda tipo, **kw: anotaciones.append((tipo, kw))),
        almacen=SimpleNamespace(agregar=lambda hs: (len(hs), 0)),
    )
    m.anotaciones = anotaciones
    it = iter(respuestas)
    monkeypatch.setattr(pet, 'ejecutar', lambda *a, **k: [next(it)])
    return m


def _resp(estado, cuerpo='', capturado=(), permitido=True, evidencia='ev.age'):
    return pet.Respuesta(
        'n5',
        permitido=permitido,
        estado=estado,
        cuerpo=cuerpo,
        capturado=list(capturado),
        evidencia=evidencia,
    )


FB = """
tecnica: auth.fuerza_bruta
cuenta: beto
umbral_bloqueo: 5
login:
  metodo: POST
  url: http://sembrada.lab.test:8080/api/login
  json: {usuario: '{{usuario}}', clave: '{{clave}}'}
exito: {estado: 200, captura: token}
claves: CLAVES_RUTA
"""


def test_cargar_rechaza_tecnica_sin_ejecutor():
    with pytest.raises(n5.N5Error, match='sin ejecutor'):
        n5.cargar('tecnica: dos.estres\n')


def test_simulacro_no_envia_nada_y_anota(monkeypatch, tmp_path):
    ruta = tmp_path / 'claves.txt'
    ruta.write_text('a\nb\nc\n', encoding='utf-8')
    m = _motor(monkeypatch, [])  # ejecutar no debe llamarse
    r = n5.correr(n5.cargar(FB.replace('CLAVES_RUTA', str(ruta))), m, simulacro=True)
    assert r.simulacro and r.intentos == 0 and not r.hallazgos
    assert any(t == 'simulacro' for t, _ in m.anotaciones)


def test_fuerza_bruta_para_al_primer_acierto_sin_mostrar_clave(monkeypatch, tmp_path):
    monkeypatch.setenv('SALVO_BETO_USUARIO', 'beto')
    ruta = tmp_path / 'claves.txt'
    ruta.write_text('mala1\nmala2\nsecreta\nnollega\n', encoding='utf-8')
    # 3.er intento acierta; el 4.º no debe enviarse.
    m = _motor(
        monkeypatch,
        [_resp(401), _resp(401), _resp(200, cuerpo='{"token": "***"}'), _resp(200)],
    )
    r = n5.correr(
        n5.cargar(FB.replace('CLAVES_RUTA', str(ruta))), m, simulacro=False, pausa=lambda s: None
    )
    assert r.exito and r.intentos == 3
    assert len(r.hallazgos) == 1 and r.hallazgos[0].severidad_herramienta == 'alta'
    texto = ' '.join(r.lineas) + r.hallazgos[0].descripcion
    for secreta in ('secreta', 'mala1', 'mala2'):
        assert secreta not in texto  # ninguna clave de la lista aparece


def test_fuerza_bruta_respeta_el_umbral(monkeypatch, tmp_path):
    monkeypatch.setenv('SALVO_BETO_USUARIO', 'beto')
    ruta = tmp_path / 'claves.txt'
    ruta.write_text('\n'.join(f'c{i}' for i in range(20)) + '\n', encoding='utf-8')
    m = _motor(monkeypatch, [_resp(401) for _ in range(4)])  # umbral 5 → tope 4
    r = n5.correr(
        n5.cargar(FB.replace('CLAVES_RUTA', str(ruta))), m, simulacro=False, pausa=lambda s: None
    )
    assert not r.exito and r.intentos == 4


ES = """
tecnica: explotacion.escritura
cuenta: beto
campo: nota
leer: {metodo: GET, url: 'http://sembrada.lab.test:8080/api/contratos/356'}
escribir: {metodo: PUT, url: 'http://sembrada.lab.test:8080/api/contratos/356', json: {nota: x}}
revertir: {metodo: PUT, url: 'http://sembrada.lab.test:8080/api/contratos/356', json: {nota: x}}
"""


def test_escritura_reversible_registra_hallazgo_y_restaura(monkeypatch):
    # leer, escribir(canario), verificar(lo trae), revertir(ok)
    def captura_canario(*a, **k):
        g = a[0]
        canario = (g.peticiones[0].json_ or {}).get('nota', '')
        captura_canario.canario = canario
        return [_resp(200, cuerpo='{"nota": "viejo"}')]

    m = _motor(monkeypatch, [])
    secuencia = iter(
        [
            _resp(200, cuerpo='{"nota": "viejo"}'),  # leer
            _resp(200),  # escribir
            None,  # verificar: se calcula abajo con el canario
            _resp(204),  # revertir
        ]
    )

    enviados = []

    def fake(*a, **k):
        g = a[0]
        enviados.append(g.peticiones[0])
        n = len(enviados)
        if n == 3:  # verificar: el cuerpo trae el canario que se escribió en el envío 2
            canario = enviados[1].json_['nota']
            return [_resp(200, cuerpo=f'{{"nota": "{canario}"}}')]
        return [next(secuencia) or _resp(200)]

    monkeypatch.setattr(pet, 'ejecutar', fake)
    r = n5.correr(n5.cargar(ES), m, simulacro=False)
    assert r.exito and len(r.hallazgos) == 1
    assert enviados[1].json_['nota'].startswith('salvo-canario-')


def test_escritura_marca_critico_si_no_revierte(monkeypatch):
    m = _motor(monkeypatch, [])
    enviados = []

    def fake(*a, **k):
        enviados.append(a[0].peticiones[0])
        n = len(enviados)
        if n == 3:
            canario = enviados[1].json_['nota']
            return [_resp(200, cuerpo=f'{{"nota": "{canario}"}}')]
        if n == 4:  # revertir falla
            return [_resp(500)]
        return [_resp(200, cuerpo='{"nota": "viejo"}')]

    monkeypatch.setattr(pet, 'ejecutar', fake)
    r = n5.correr(n5.cargar(ES), m, simulacro=False)
    assert any(h.severidad_herramienta == 'critica' for h in r.hallazgos)
