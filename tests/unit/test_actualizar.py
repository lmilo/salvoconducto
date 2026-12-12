"""`actualizar --normas`: compara fuentes oficiales contra una huella guardada y avisa, sin
tocar ninguna norma. La red va monkeypatcheada."""

from salvoconducto import actualizar as act
from salvoconducto import http_fijo, red
from salvoconducto.catalogo import Catalogo
from salvoconducto.models import Norma


def _norma(id_, url, literal='without authorization') -> Norma:
    return Norma.model_validate(
        {
            'id': id_,
            'jurisdiccion': 'US',
            'tipo': 'penal',
            'instrumento': 'x',
            'titulo_oficial': 'x',
            'resumen': 'x',
            'ingrediente_autorizacion': {
                'literal': literal,
                'tipo': 'autorizacion_titular',
                'quien_autoriza': 'titular_sistema',
            },
            'fuentes': [{'url': url, 'consultado': '2026-12-12'}],
            'estado_verificacion': 'verificado',
            'vigencia': {'ultima_revision': '2026-12-12'},
            'mensaje_previo': {'es': 'x', 'en': 'x'},
        }
    )


def _cat(*normas) -> Catalogo:
    c = Catalogo()
    for n in normas:
        c.normas[n.id] = n
    return c


def test_revisar_marca_igual_cambio_y_nueva():
    cat = _cat(
        _norma('n-igual', 'https://law.test/a'),
        _norma('n-cambio', 'https://law.test/b'),
        _norma('n-nueva', 'https://law.test/c'),
    )
    textos = {
        'https://law.test/a': 'el acceso without authorization es delito',
        'https://law.test/b': 'texto nuevo y distinto, without authorization',
        'https://law.test/c': 'otra cosa without authorization',
    }
    huellas = {
        'https://law.test/a': act.huella('el acceso without authorization es delito'),
        'https://law.test/b': act.huella('TEXTO VIEJO without authorization'),
    }
    res = {
        r.norma_id: r
        for r in act.revisar(cat, huellas, bajar=lambda u: act.Descarga(True, textos[u]))
    }
    assert res['n-igual'].fuentes[0].estado == 'igual'
    assert res['n-cambio'].fuentes[0].estado == 'cambió'
    assert res['n-nueva'].fuentes[0].estado == 'nueva'
    # El literal está en los tres textos.
    assert all(r.literal_presente for r in res.values())


def test_revisar_detecta_literal_ausente():
    cat = _cat(_norma('n', 'https://law.test/x', literal='exceeds authorized access'))
    res = act.revisar(
        cat, {}, bajar=lambda u: act.Descarga(True, 'la ley se reescribió, ya no dice la frase')
    )
    assert res[0].literal_presente is False


def test_revisar_literal_partido_exige_todos_los_fragmentos():
    cat = _cat(
        _norma('n', 'https://law.test/x', literal='store information ... terminal equipment')
    )
    presente = act.revisar(
        cat,
        {},
        bajar=lambda u: act.Descarga(True, 'must not store information in the terminal equipment'),
    )
    ausente = act.revisar(
        cat, {}, bajar=lambda u: act.Descarga(True, 'must not store information somewhere else')
    )
    assert presente[0].literal_presente is True
    assert ausente[0].literal_presente is False


def test_revisar_fuente_ilegible_no_evalua_literal():
    cat = _cat(_norma('n', 'https://law.test/x'))
    res = act.revisar(cat, {}, bajar=lambda u: act.Descarga(False, motivo='estado 404'))
    assert res[0].fuentes[0].estado == 'no_leida'
    assert res[0].literal_presente is None


def test_descargar_rechaza_redireccion_a_otro_dominio(monkeypatch):
    def fake_resolver(host):
        return red.Resolucion(host=host, ips=[__import__('ipaddress').ip_address('93.184.216.34')])

    def fake_obtener(host, ip, ruta, esquema, puerto=None, **kw):
        return http_fijo.Respuesta(estado=301, redireccion='https://evil.test/phish')

    monkeypatch.setattr(http_fijo, 'obtener', fake_obtener)
    d = act.descargar('https://law.test/a', resolver=fake_resolver)
    assert not d.ok and d.redirige_fuera == 'https://evil.test/phish'


def test_descargar_sigue_redireccion_del_mismo_dominio(monkeypatch):
    import ipaddress

    def fake_resolver(host):
        return red.Resolucion(host=host, ips=[ipaddress.ip_address('93.184.216.34')])

    paso = {'n': 0}

    def fake_obtener(host, ip, ruta, esquema, puerto=None, **kw):
        paso['n'] += 1
        if paso['n'] == 1:
            return http_fijo.Respuesta(estado=301, redireccion='/final')
        return http_fijo.Respuesta(estado=200, cuerpo=b'<p>without authorization</p>')

    monkeypatch.setattr(http_fijo, 'obtener', fake_obtener)
    d = act.descargar('https://law.test/a', resolver=fake_resolver)
    assert d.ok and 'without authorization' in d.texto


def test_informe_md_resume_cambios_y_literales():
    cat = _cat(_norma('n-cambio', 'https://law.test/b', literal='frase que falta'))
    res = act.revisar(
        cat, {'https://law.test/b': 'otra'}, bajar=lambda u: act.Descarga(True, 'texto sin la cita')
    )
    md = act.informe_md(res)
    assert 'Literal de autorización ausente' in md and 'n-cambio' in md
    assert 'No** modifica' in md
