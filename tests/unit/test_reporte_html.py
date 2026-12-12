"""M4: reporte HTML autocontenido y PDF. Sin red ni Docker; el PDF se salta sin WeasyPrint."""

import re

import pytest
from conftest import AHORA, es_publica_prueba, resolver_falso

from salvoconducto import doctor, guardian
from salvoconducto import reporte_html as rh
from salvoconducto.bitacora import Bitacora
from salvoconducto.encargo import Encargo
from salvoconducto.hallazgos import Almacen, Hallazgo

JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
VECTOR = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N'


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


@pytest.fixture
def encargo(aut, cat, llave, tmp_path):
    plan = guardian.firmar_plan(
        guardian.construir_plan(
            aut, cat, resolver=resolver_falso(), es_publica=es_publica_prueba, ahora=AHORA
        ),
        llave,
    )
    e = Encargo(tmp_path / aut.id)
    e.crear()
    Bitacora(e.bitacora, aut.id, llave).anotar('evento', nota='x')
    alm = Almacen(e.raiz / 'hallazgos.json')
    alm.agregar(
        [
            _h(
                titulo='Panel expuesto',
                regla='a',
                descripcion='El panel de administración responde sin sesión.',
                # `referencias` no pasa por el validador del modelo: el reporte debe taparlo.
                referencias=['https://docs.example.org/guia', f'https://x.test/?t={JWT}'],
            ),
            _h(titulo='Cabecera faltante', regla='b', descripcion='Falta HSTS.'),
        ]
    )
    h = alm.obtener('H-0001')
    h.estado, h.pasos = 'verificado', ['salvoconducto request AUT x.yml']
    alm.actualizar(h.con_vector(VECTOR))
    return e, plan


def _html(encargo, aut, cat, **kw):
    e, plan = encargo
    return rh.renderizar_html(e, aut, plan, cat, **kw)


def test_html_sin_referencias_externas(encargo, aut, cat):
    html = _html(encargo, aut, cat)
    externas = re.findall(r'<(\w+)[^>]*?\b(?:src|href)\s*=\s*["\']?https?:', html, re.I)
    assert externas and set(t.lower() for t in externas) == {'a'}  # solo enlaces de texto
    assert not re.search(r'url\(\s*["\']?https?:', html, re.I)
    assert '@import' not in html
    assert not re.search(r'<link[^>]+rel=["\']?stylesheet', html, re.I)
    assert '<script src' not in html
    assert html.count('@font-face') == len(rh.FUENTES)
    assert '__SC' not in html  # no quedó ningún marcador sin reemplazar


def test_html_enmascara_secreto_sembrado(encargo, aut, cat):
    html = _html(encargo, aut, cat)
    assert JWT not in html and 'eyJ***' in html
    # Las fuentes se incrustan después del enmascarado: su base64 sigue íntegro.
    assert 'url(data:font/woff2;base64,' in html and '***' not in html.split('</style>')[0]


def test_html_funciona_sin_js(encargo, aut, cat):
    html = re.sub(r'<script>.*?</script>', '', _html(encargo, aut, cat), flags=re.S)
    assert '<details class="hallazgo" id="H-0001" data-sev="alta" open>' in html
    assert '<details class="hallazgo" id="H-0002" data-sev="media">' in html
    # El contenido plegado está en el DOM: sin JS se despliega con un clic y se imprime.
    assert 'salvoconducto request AUT x.yml' in html and 'Falta HSTS.' in html
    # El filtro es CSS puro (casillas + :has), no depende de JS.
    assert 'id="f-alta" checked' in html and 'id="f-media" checked' in html
    assert "body:has(#f-media:not(:checked)) [data-sev='media']" in html
    for seccion in ('Resumen ejecutivo', 'Matriz de cobertura', 'Sello de integridad'):
        assert seccion in html


def test_html_sello_y_contexto(encargo, aut, cat):
    e, plan = encargo
    html = _html(encargo, aut, cat)
    assert plan.auth_hash[:8] in html and aut.id in html
    # El hash se lee por bloques de 8 pero se copia de corrido.
    assert f'<span class="b">{plan.auth_hash[:8]}</span><span class="b">' in html
    assert 'CVSS 4.0 <strong class="num">8.7</strong>' in html


def test_logo_del_auditor(encargo, aut, cat, tmp_path):
    svg = tmp_path / 'logo.svg'
    svg.write_text('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"/>')
    html = _html(encargo, aut, cat, logo_auditor=svg)
    assert 'class="casilla-auditor__logo" src="data:image/svg+xml;base64,' in html
    assert '<img class="casilla-auditor__logo"' not in _html(encargo, aut, cat)
    malo = tmp_path / 'logo.gif'
    malo.write_bytes(b'GIF89a')
    with pytest.raises(rh.LogoInvalido):
        _html(encargo, aut, cat, logo_auditor=malo)
    falso = tmp_path / 'logo.png'
    falso.write_text('no soy un png')
    with pytest.raises(rh.LogoInvalido):
        _html(encargo, aut, cat, logo_auditor=falso)


def test_doctor_avisa_sin_weasyprint():
    assert doctor.evaluar_pdf(True)[0] == 'ok'
    estado, _, msg = doctor.evaluar_pdf(False)
    assert estado == 'aviso' and 'uv sync --extra pdf' in msg


@pytest.mark.skipif(not rh.weasyprint_disponible(), reason='WeasyPrint no instalado')
def test_pdf_se_genera(encargo, aut, cat, tmp_path):
    doc = rh.documento(_html(encargo, aut, cat))
    assert round(doc.pages[0].width) == 816  # Carta: 8,5 in = 816 px CSS
    assert len(doc.pages) >= 4  # portada, contenido, cuerpo y sello
    destino = tmp_path / 'r.pdf'
    doc.write_pdf(destino)
    datos = destino.read_bytes()
    assert datos.startswith(b'%PDF-') and len(datos) > 20_000


def test_papel_a4_y_desconocido():
    css = '@page { size: letter /*papel*/; }'
    assert rh.con_papel(css, 'A4') == '@page { size: A4 /*papel*/; }'
    assert rh.con_papel(css, 'Letter') == css
    with pytest.raises(ValueError):
        rh.con_papel(css, 'Legal')
