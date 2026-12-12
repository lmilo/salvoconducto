"""M3: enmascarado, evidencia cifrada, hallazgos con CVSS 4.0, cobertura, requests grabados
y reporte. Sin Docker: el contenedor de `request` se reemplaza por una función."""

import base64
import json
import subprocess
from pathlib import Path

import pytest
from conftest import AHORA, es_publica_prueba, resolver_falso

from salvoconducto import autorizacion as autz
from salvoconducto import cobertura as cob
from salvoconducto import guardian
from salvoconducto import peticiones as pet
from salvoconducto.bitacora import Bitacora
from salvoconducto.control import EstadoControl
from salvoconducto.encargo import Encargo
from salvoconducto.enmascarar import detectar, enmascarar, enmascarar_obj
from salvoconducto.evidencia import Boveda
from salvoconducto.hallazgos import Almacen, Hallazgo, puntuar
from salvoconducto.models import CuentaPrueba

JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'


# ---------------------------------------------------------------- enmascarado


@pytest.mark.parametrize(
    'texto, no_debe_quedar',
    [
        (f'token: {JWT}', JWT),
        ('Authorization: Bearer abcdefghijklmnop123', 'abcdefghijklmnop123'),
        ('Cookie: session=s3cr3tvalor; other=1', 's3cr3tvalor'),
        ('aws AKIAIOSFODNN7EXAMPLE fin', 'IOSFODNN7EXAMPLE'),
        ('{"password": "hunter22"}', 'hunter22'),
        ('postgres://admin:clave123@db.local/x', 'clave123'),
        ('tarjeta 4111 1111 1111 1111', '4111 1111 1111 1111'),
        ('-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----', 'MIIabc'),
        ('escribe a admin@juice-sh.op', 'admin@'),
    ],
)
def test_enmascara(texto, no_debe_quedar):
    assert no_debe_quedar not in enmascarar(texto)
    assert detectar(texto)


def test_no_enmascara_numeros_que_no_son_tarjeta():
    assert enmascarar('pedido 1234 5678 9012 3456') == 'pedido 1234 5678 9012 3456'


def test_enmascara_claves_de_objetos_sin_tapar_de_mas():
    o = enmascarar_obj(
        {'accessToken': 'x1', 'user': {'Password': 'y'}, 'shipping': 'calle 1', 'items': [1]}
    )
    assert o['accessToken'] == '***' and o['user']['Password'] == '***'
    assert o['shipping'] == 'calle 1'


# ---------------------------------------------------------------- evidencia


def test_evidencia_cifrada_enmascarada_y_borrado_criptografico(tmp_path):
    bov = Boveda(tmp_path / 'evidencia', 'AUT-20270110-abcdef', dir_llave=tmp_path / 'llaves')
    p = bov.guardar('prueba', f'respuesta con {JWT}')
    crudo = (tmp_path / 'evidencia' / p.archivo).read_bytes()
    assert crudo.startswith(b'age-encryption.org/v1')
    assert b'respuesta' not in crudo
    claro = bov.leer(p.archivo)
    assert 'respuesta con' in claro and JWT not in claro
    assert oct(bov.ruta_llave.stat().st_mode)[-3:] == '600'
    assert bov.destruir_llave()
    with pytest.raises(FileNotFoundError):
        bov.leer(p.archivo)


def test_evidencia_rechaza_rutas(tmp_path):
    bov = Boveda(tmp_path, 'AUT-20270110-abcdef', dir_llave=tmp_path)
    with pytest.raises(ValueError):
        bov.leer('../autorizacion.yml')


# ---------------------------------------------------------------- hallazgos y CVSS


def test_cvss4_calcula_puntaje_y_severidad():
    puntaje, sev, vector = puntuar(
        'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'
    )
    assert (puntaje, sev) == (8.7, 'alta')
    assert vector.startswith('CVSS:4.0/')
    with pytest.raises(ValueError):
        puntuar('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N')


def _h(**kw):
    base = dict(
        tecnica='vuln.plantillas_no_intrusivas',
        herramienta='nuclei',
        host='app.cliente.test',
        titulo='X',
        regla='r1',
        severidad_herramienta='media',
    )
    return Hallazgo(**(base | kw))


def test_almacen_deduplica_y_enmascara(tmp_path):
    alm = Almacen(tmp_path / 'hallazgos.json')
    assert alm.agregar([_h(descripcion=f'jwt {JWT}'), _h(regla='r2')]) == (2, 0)
    assert alm.agregar([_h()]) == (0, 1)
    hs = alm.cargar()
    assert [h.id for h in hs] == ['H-0001', 'H-0002']
    assert hs[0].visto == 2 and hs[0].severidad == 'media' and hs[0].estado == 'sin_verificar'
    assert JWT not in (tmp_path / 'hallazgos.json').read_text()


# ---------------------------------------------------------------- plan de prueba


def _plan(aut, cat, llave):
    p = guardian.construir_plan(
        aut, cat, resolver=resolver_falso(), es_publica=es_publica_prueba, ahora=AHORA
    )
    return guardian.firmar_plan(p, llave)


def _control(aut):
    return EstadoControl(
        auth_id=aut.id,
        hash=autz.hash_canonico(aut),
        nonce='n',
        verificaciones={h: 'dns:cliente.test' for h in ('app.cliente.test', 'cdn.cliente.test')},
        verificado_en=AHORA,
    )


def test_cobertura_nunca_cumple_sin_corrida(aut, cat, llave):
    p = _plan(aut, cat, llave)
    filas = {f.control.id: f for f in cob.matriz(p, [], [], {})}
    assert filas['web.exposicion'].estado == 'no_verificado'
    assert 'no se ejecutó' in filas['web.exposicion'].motivo
    assert filas['authz.objetos'].estado == 'no_verificado'
    corridas = [{'tecnica': 'descubrimiento.rutas', 'ok': True}]
    filas = {f.control.id: f for f in cob.matriz(p, corridas, [], {})}
    assert filas['web.exposicion'].estado == 'no_verificado'  # falta nuclei
    assert 'vuln.plantillas_no_intrusivas' in filas['web.exposicion'].motivo
    corridas.append({'tecnica': 'vuln.plantillas_no_intrusivas', 'ok': True})
    filas = {f.control.id: f for f in cob.matriz(p, corridas, [], {})}
    assert filas['web.exposicion'].estado == 'cumple'
    verificado = _h(tecnica='descubrimiento.rutas', estado='verificado', severidad='alta', id='H-1')
    filas = {f.control.id: f for f in cob.matriz(p, corridas, [verificado], {})}
    assert filas['web.exposicion'].estado == 'falla'


def test_cobertura_manual_exige_motivo(tmp_path):
    with pytest.raises(ValueError):
        cob.decidir(tmp_path / 'c.json', 'web.exposicion', 'cumple', '', 'yo')
    with pytest.raises(ValueError):
        cob.decidir(tmp_path / 'c.json', 'inventado', 'cumple', 'motivo suficiente', 'yo')
    d = cob.decidir(
        tmp_path / 'c.json', 'correo.transporte', 'no_aplica', 'el dominio no tiene MX', 'yo'
    )
    assert d['estado'] == 'no_aplica'


# ---------------------------------------------------------------- requests grabados


class _Compuerta:
    def ingerir(self, b):
        return 0


def _correr_falso(enviadas):
    def correr(c, imagen, argv, entrada=None, timeout=60):
        p = json.loads(entrada)
        enviadas.append(p)
        if p['url'].endswith('/login'):
            cuerpo = {'authentication': {'token': JWT}}
        else:
            cuerpo = {'basket': 2, 'echo': p['cabeceras'].get('Authorization')}
        datos = {
            'estado': 200,
            'cabeceras': [['Content-Type', 'application/json'], ['Set-Cookie', 'sid=abcdefgh123']],
            'cuerpo_b64': base64.b64encode(json.dumps(cuerpo).encode()).decode(),
        }
        return subprocess.CompletedProcess([], 0, json.dumps(datos), '')

    return correr


def test_request_guardian_cuentas_y_capturas(aut, cat, llave, tmp_path):
    aut = aut.model_copy(
        update={
            'cuentas_prueba': [
                CuentaPrueba(rol='a', host='app.cliente.test', usuario_env='U_A', clave_env='C_A')
            ]
        }
    )
    p = _plan(aut, cat, llave)
    guion = pet.cargar(
        """
tecnica: descubrimiento.rutas
peticiones:
  - {nombre: login, metodo: GET, url: 'https://app.cliente.test/login', cuenta: a,
     cabeceras: {X-U: '{{usuario}}', X-C: '{{clave}}'}, capturar: {tok: authentication.token}}
  - {nombre: ajena, url: 'https://app.cliente.test/rest/basket/2',
     cabeceras: {Authorization: 'Bearer {{var:tok}}'}}
  - {nombre: escritura, metodo: POST, url: 'https://app.cliente.test/rest/basket/2', json: {a: 1}}
  - {nombre: excluida, url: 'https://app.cliente.test/admin/usuarios'}
  - {nombre: fuera, url: 'https://otro.test/'}
  - {nombre: cuenta-mala, url: 'https://app.cliente.test/x', cuenta: z}
"""
    )
    enviadas: list = []
    b = Bitacora(tmp_path / 'bitacora', aut.id, llave)
    bov = Boveda(tmp_path / 'evidencia', aut.id, dir_llave=tmp_path / 'llaves')
    rs = pet.ejecutar(
        guion, p, aut, cat, _control(aut), _Compuerta(), b, bov,
        entorno={'U_A': 'ana@cliente.test', 'C_A': 'Sup3rClave!'},
        correr=_correr_falso(enviadas), ahora=AHORA,
    )  # fmt: skip
    r = {x.nombre: x for x in rs}
    assert r['login'].permitido and r['login'].capturado == ['tok']
    assert enviadas[0]['cabeceras'] == {'X-U': 'ana@cliente.test', 'X-C': 'Sup3rClave!'}
    assert enviadas[1]['cabeceras']['Authorization'] == f'Bearer {JWT}'
    assert len(enviadas) == 2  # lo demás no llegó al contenedor
    assert not r['escritura'].permitido and 'POST' in r['escritura'].motivo
    assert not r['excluida'].permitido and 'excluida' in r['excluida'].motivo
    assert not r['fuera'].permitido
    assert not r['cuenta-mala'].permitido
    visible = (
        json.dumps([x.__dict__ for x in rs])
        + (tmp_path / 'bitacora' / 'bitacora.jsonl').read_text()
    )
    for secreto in (JWT, 'Sup3rClave!', 'abcdefgh123'):
        assert secreto not in visible
    assert JWT not in bov.leer(r['ajena'].evidencia)


def test_request_rechaza_formatos_peligrosos():
    with pytest.raises(ValueError):
        pet.cargar('tecnica: x\npeticiones: [{nombre: a, url: "http://h/", metodo: TRACE}]')
    with pytest.raises(ValueError):
        pet._host_puerto_ruta('http://u:p@h/')
    with pytest.raises(ValueError):
        pet._host_puerto_ruta('file:///etc/passwd')


# ---------------------------------------------------------------- reporte


def test_reporte_separa_verificados_y_enmascara(aut, cat, llave, tmp_path):
    p = _plan(aut, cat, llave)
    e = Encargo(tmp_path / aut.id)
    e.crear()
    Bitacora(e.bitacora, aut.id, llave).anotar('evento', nota='x')
    alm = Almacen(e.raiz / 'hallazgos.json')
    alm.agregar(
        [
            _h(titulo='Panel expuesto', regla='a', descripcion=f'token {JWT}'),
            _h(titulo='Cabecera faltante', regla='b'),
        ]
    )
    h = alm.obtener('H-0001')
    h.estado, h.pasos = 'verificado', ['salvoconducto request AUT x.yml']
    alm.actualizar(h.con_vector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'))
    from salvoconducto import reporte

    md = reporte.renderizar(e, aut, p, cat)
    assert '### H-0001 · Panel expuesto' in md
    assert 'CVSS 4.0 **8.7**' in md
    seccion4 = md.split('## 4.')[1].split('## 5.')[0]
    assert 'Cabecera faltante' in seccion4 and 'Panel expuesto' not in seccion4
    assert '## 5. Matriz de cobertura' in md and 'No verificado' in md
    assert JWT not in md
    assert Path(e.raiz).exists()


def test_request_variables_en_url_y_nunca_credenciales(aut, cat, llave, tmp_path):
    p = _plan(aut, cat, llave)
    guion = pet.cargar(
        """
tecnica: descubrimiento.rutas
peticiones:
  - {nombre: login, url: 'https://app.cliente.test/login', capturar: {tok: authentication.token}}
  - {nombre: con-var, url: 'https://app.cliente.test/rest/{{var:tok}}'}
  - {nombre: con-clave, url: 'https://app.cliente.test/x?c={{clave}}'}
"""
    )
    enviadas: list = []
    b = Bitacora(tmp_path / 'b', aut.id, llave)
    bov = Boveda(tmp_path / 'e', aut.id, dir_llave=tmp_path / 'k')
    rs = pet.ejecutar(
        guion, p, aut, cat, _control(aut), _Compuerta(), b, bov, entorno={},
        correr=_correr_falso(enviadas), ahora=AHORA,
    )  # fmt: skip
    assert enviadas[1]['url'] == f'https://app.cliente.test/rest/{JWT}'
    assert not rs[2].permitido and 'clave' in rs[2].motivo
    assert JWT not in (tmp_path / 'b' / 'bitacora.jsonl').read_text()


def test_enmascarado_conserva_json_y_escapes():
    import json as _json

    from salvoconducto.enmascarar import enmascarar_documento

    js = 'document.cookie=u.join(";")'
    linea = _json.dumps({'body': js, 'token': 'abc123', 'h': {'Authorization': f'Bearer {JWT}'}})
    for texto in (linea, linea + '\n' + linea + '\n', _json.dumps([1, {'password': 'x1'}])):
        out = enmascarar_documento(texto)
        for parte in out.splitlines():
            _json.loads(parte)
        assert JWT not in out and 'abc123' not in out and 'x1"' not in out
    assert '\\"' not in enmascarar(r'cookie=u.join(\"a\")').replace(r'\"a\"', '')


def test_vigilante_corta_herramienta_sin_trafico(tmp_path):
    import time as _t

    from salvoconducto.compuerta import _con_vigilante

    log = tmp_path / 'proxy.jsonl'
    log.write_text('')
    inicio = _t.monotonic()
    r = _con_vigilante(
        ['sh', '-c', 'echo parcial; sleep 30'], 'salvo-herr-inexistente', log, 1, 60, None
    )
    assert _t.monotonic() - inicio < 20
    assert r.returncode == -9 and r.stdout.strip() == 'parcial'
    assert 'sin tráfico' in r.stderr


def test_ruta_segura_del_proxy():
    import importlib.util
    import sys
    import types

    falso = types.SimpleNamespace(HTTPFlow=object, Response=object)
    sys.modules.setdefault('mitmproxy', types.SimpleNamespace(http=falso))
    spec = importlib.util.spec_from_file_location('addon_compuerta', 'compuerta/addon.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefgh'
    r = m.ruta_segura(f'/a/{jwt}/b?token={jwt}&q=hola')
    assert 'eyJ' not in r and 'hola' not in r and r.endswith('?token=***&q=***')
    con_credencial = '/https://' + 'ana' + ':' + 'inventada' + '@x.test/'
    assert m.ruta_segura(con_credencial) == '/https://***@x.test/'
    assert 'pepe' not in m.ruta_segura('/redir/pepe@dominio.test')
    assert m.ruta_segura('/rest/basket/3') == '/rest/basket/3'


def test_propuesta_de_remediacion_prioriza_lo_confirmado():
    from salvoconducto import remediacion as rem
    from salvoconducto.cobertura import CONTROLES, Fila
    from salvoconducto.hallazgos import Hallazgo

    c = {x.id: x for x in CONTROLES}
    base = dict(tecnica='t', herramienta='h', host='a.test', titulo='x')
    idor = Hallazgo(id='H-1', severidad='alta', estado='verificado', origen='agente', **base)
    csp = Hallazgo(id='H-2', severidad='media', estado='sin_verificar', **base)
    info = Hallazgo(id='H-3', severidad='info', estado='sin_verificar', **base)
    matriz = [
        Fila(c['web.cabeceras'], 'no_verificado', 'm', ['H-2', 'H-3']),
        Fila(c['authz.objetos'], 'falla', 'm', ['H-1']),
        Fila(c['tls.configuracion'], 'no_verificado', 'm', []),
    ]
    ps = rem.propuesta(matriz, [idor, csp, info])
    assert [p.control for p in ps] == ['authz.objetos', 'web.cabeceras']
    assert ps[0].confirmado and ps[0].prioridad == 'Esta semana'
    assert [h.id for h in ps[1].hallazgos] == ['H-2']  # lo informativo no entra
    doble = matriz + [Fila(c['web.componentes'], 'no_verificado', 'm', ['H-2'])]
    assert len(rem.propuesta(doble, [idor, csp, info])) == 2  # H-2 no se cobra dos veces
    v = rem.veredicto(ps, matriz)
    assert 'un problema grave' in v and '2 áreas sin revisar' in v


def test_almacen_no_pierde_hallazgos_con_escrituras_simultaneas(tmp_path):
    from concurrent.futures import ProcessPoolExecutor

    ruta = tmp_path / 'hallazgos.json'
    with ProcessPoolExecutor(4) as ex:
        list(ex.map(_agregar_uno, [(ruta, i) for i in range(24)]))
    from salvoconducto.hallazgos import Almacen

    hs = Almacen(ruta).cargar()
    assert len(hs) == 24 and len({h.id for h in hs}) == 24


def _agregar_uno(args):
    from salvoconducto.hallazgos import Almacen, Hallazgo

    ruta, i = args
    h = Hallazgo(
        tecnica='t',
        herramienta='h',
        host='a.test',
        titulo=f'hallazgo {i}',
        url=f'http://a.test/{i}',
    )
    Almacen(ruta).agregar([h])


def test_capturar_de_html_cookies_y_cabeceras():
    from salvoconducto.peticiones import capturar

    html = "<form><input type='hidden' name='user_token' value='9f8e7d6c' /></form>"
    cab = [
        ['Set-Cookie', 'security=low; path=/'],
        ['Set-Cookie', 'PHPSESSID=abc123; path=/; HttpOnly'],
        ['Location', '/index.php'],
    ]
    assert capturar(r"regex:name='user_token' value='([0-9a-f]+)'", html, cab) == '9f8e7d6c'
    assert capturar('cookie:PHPSESSID', html, cab) == 'abc123'
    assert capturar('cabecera:location', html, cab) == '/index.php'
    assert capturar('a.b.1', '{"a": {"b": [0, 7]}}', []) == '7'  # sintaxis de siempre
    import pytest

    with pytest.raises(KeyError):
        capturar('cookie:otra', html, cab)
    with pytest.raises(KeyError):
        capturar('regex:no-hay-grupo', html, cab)
