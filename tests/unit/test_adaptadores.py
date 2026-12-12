"""Parsers y argv de los adaptadores, con salidas sintéticas con la forma de cada
herramienta (sin Docker). Lo que importa: el ritmo y el proxy del plan siempre van en el
argv, las técnicas intrusivas nunca, y nada sale sin enmascarar."""

import json

from salvoconducto import adaptadores as ad
from salvoconducto.compuerta import PROXY

CTX = ad.Ctx(
    host='app.test', ip='198.51.100.10', puerto=443, puertos=[80, 443], esquema='https', rps=3
)
JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'


def _s(stdout='', archivos=None, codigo=0):
    return ad.Salida(codigo=codigo, stdout=stdout, stderr='', archivos=archivos or {})


def test_todo_adaptador_de_red_lleva_proxy_y_ritmo():
    for cadena in ad.ADAPTADORES.values():
        for a in cadena:
            argv = a.argv(CTX)
            if a.offline or a.directo:
                continue
            texto = ' '.join(argv)
            if a.herramienta == 'zap':
                # ZAP no tiene flag de ritmo: lo aplica el proxy de la compuerta por host.
                assert 'httpProxy.host=127.0.0.1' in texto and 'httpProxy.port=8080' in texto
                continue
            assert PROXY in texto, a.herramienta
            assert '3' in argv or '3/s' in argv, a.herramienta  # ritmo del plan


def test_nuclei_excluye_intrusivas_y_oast():
    argv = ad.NUCLEI.argv(CTX)
    etags = argv[argv.index('-etags') + 1]
    for t in ('intrusive', 'dos', 'fuzz', 'oast', 'rce', 'sqli', 'lfi', 'ssrf'):
        assert t in etags.split(',')
    assert argv[argv.index('-et') + 1] == ad.EXCLUIR_UNSAFE
    assert '-tags' not in argv
    assert ad.NUCLEI_TAKEOVER.argv(CTX)[-2:] == ['-tags', 'takeover']


def test_schemathesis_solo_get_sin_stateful():
    argv = ad.SCHEMATHESIS.argv(CTX)
    assert argv[argv.index('--include-method') + 1] == 'GET'
    assert 'stateful' not in argv[argv.index('--phases') + 1]


def test_directas_y_offline():
    assert ad.NAABU.directo and ad.TESTSSL.directo and ad.TESTSSL.solo_tls
    assert ad.BETTERLEAKS.offline
    assert '--validation' not in ad.BETTERLEAKS.argv(CTX)
    argv = ad.NAABU.argv(CTX)
    assert argv[argv.index('-p') + 1] == '80,443' and argv[argv.index('-s') + 1] == 'c'


def test_nuclei_parsea():
    linea = {
        'template-id': 'prometheus-metrics',
        'info': {
            'name': 'Prometheus Metrics',
            'severity': 'medium',
            'reference': ['https://x'],
            'classification': {'cwe-id': ['cwe-200']},
        },
        'matched-at': 'https://app.test/metrics',
        'extracted-results': [f'Bearer {JWT}'],
    }
    [h] = ad._nuclei(_s(json.dumps(linea) + '\nbasura\n'), CTX)
    assert (h.regla, h.severidad_herramienta, h.url) == (
        'prometheus-metrics',
        'media',
        'https://app.test/metrics',
    )
    assert h.cwe == ['CWE-200'] and JWT not in json.dumps(h.datos)


def test_zap_parsea_reporte_y_tolera_salida_con_avisos():
    rep = {
        'site': [
            {
                'alerts': [
                    {
                        'alertRef': '10038',
                        'name': 'Content Security Policy (CSP) Header Not Set',
                        'riskcode': '2',
                        'confidence': '3',
                        'desc': '<p>Falta CSP</p>',
                        'solution': '<p>Ponla</p>',
                        'reference': '<p>https://developer.mozilla.org/x</p>',
                        'cweid': '693',
                        'instances': [{'uri': 'https://app.test/', 'evidence': ''}],
                    }
                ]
            }
        ]
    }
    s = _s(archivos={'zap.json': json.dumps(rep).encode()}, codigo=2)
    assert ad._zap_exito(s) is None
    [h] = ad._zap(s, CTX)
    assert h.severidad_herramienta == 'media' and h.descripcion == 'Falta CSP'
    assert h.cwe == ['CWE-693'] and h.referencias == ['https://developer.mozilla.org/x']
    assert ad._zap_exito(_s(codigo=3)) is not None


def test_testssl_ignora_ok_e_info():
    datos = [
        {'id': 'TLS1', 'severity': 'LOW', 'finding': 'offered (deprecated)', 'cwe': 'CWE-327'},
        {'id': 'cert', 'severity': 'OK', 'finding': 'bien'},
        {'id': 'x', 'severity': 'INFO', 'finding': 'dato'},
    ]
    hs = ad._testssl(_s(archivos={'testssl.json': json.dumps(datos).encode()}), CTX)
    assert [h.regla for h in hs] == ['TLS1'] and hs[0].severidad_herramienta == 'baja'


def test_rutas_sensibles():
    hs = ad.hallazgos_de_rutas(
        ['http://j.test:3000/ftp', 'http://j.test:3000/assets/logo.png', 'http://j.test:3000/metrics',
         'http://j.test:3000/ftp/package.json.bak'],
        'ffuf',
    )  # fmt: skip
    assert sorted(h.url for h in hs) == [
        'http://j.test:3000/ftp',
        'http://j.test:3000/ftp/package.json.bak',
        'http://j.test:3000/metrics',
    ]
    assert hs[0].host == 'j.test'


def test_ffuf_no_cuenta_como_accesible_lo_que_redirige_al_login():
    # Salida real de ffuf contra DVWA: /phpinfo.php responde 302 → login.php.
    filas = [
        {'status': 302, 'url': 'http://dvwa.lab.test:80/phpinfo.php', 'redirectlocation': 'login.php'},
        {'status': 301, 'url': 'http://dvwa.lab.test:80/config',
         'redirectlocation': 'http://dvwa.lab.test/config/'},
        {'status': 200, 'url': 'http://dvwa.lab.test:80/php.ini', 'redirectlocation': ''},
        {'status': 301, 'url': 'http://j.test:3000/ftp', 'redirectlocation': '/ftp/'},
    ]  # fmt: skip
    s = _s('\n'.join(json.dumps(f) for f in filas))
    # /config (301 a sí mismo con barra) y /php.ini (200) sí cuentan; el 302 al login no.
    assert [h.url for h in ad.FFUF.parsear(s, CTX)] == [
        'http://dvwa.lab.test:80/config',
        'http://dvwa.lab.test:80/php.ini',
        'http://j.test:3000/ftp',
    ]
    # La ruta sigue en la superficie: existe, aunque esté detrás del login.
    assert 'http://dvwa.lab.test:80/phpinfo.php' in ad.FFUF.superficie(s, CTX)['rutas']


def test_secretos_js_prepara_y_parsea(tmp_path):
    katana = '\n'.join(
        json.dumps(x)
        for x in [
            {
                'request': {'endpoint': 'https://app.test/main.js'},
                'response': {'status_code': 200, 'body': f'const k="{JWT}"'},
            },
            {
                'request': {'endpoint': 'https://app.test/'},
                'response': {'status_code': 200, 'body': '<html>'},
            },
        ]
    )
    ad._preparar_js({'katana': _s(katana)}, tmp_path)
    indice = json.loads((tmp_path / 'indice.json').read_text())
    assert list(indice.values()) == ['https://app.test/main.js']
    reporte = [{'RuleID': 'jwt', 'Description': 'JSON Web Token', 'File': '/salvo/in/js-00000.js',
                'StartLine': 1, 'Match': f'k="{JWT}"', 'Secret': 'REDACTED'}]  # fmt: skip
    s = _s(json.dumps(reporte), {'indice.json': json.dumps(indice).encode()})
    [h] = ad._betterleaks(s, ad.Ctx.offline())
    assert h.url == 'https://app.test/main.js' and h.host == 'app.test'
    assert h.severidad_herramienta == 'alta' and JWT not in h.model_dump_json()


def test_schemathesis_tolerante():
    ev = {
        'ScenarioFinished': {
            'recorder': {
                'label': 'GET /api/x',
                'checks': [{'name': 'not_a_server_error', 'status': 'FAILURE', 'failure': {'title': 'Server error'}}],
            }
        }
    }  # fmt: skip
    hs = ad._schemathesis(_s(archivos={'reporte.ndjson': json.dumps(ev).encode()}), CTX)
    assert len(hs) == 1 and hs[0].severidad_herramienta == 'media'


def test_katana_filtra_terceros_y_saca_rutas_spa():
    c = ad.Ctx('j.test', '192.0.2.10', 3000, [3000], 'http', 3)
    filas = [
        {'request': {'endpoint': 'http://j.test:3000/main.js'},
         'response': {'status_code': 200, 'body': 'routerLink`,`/score-board`;{path:`administration`}'}},
        {'request': {'endpoint': 'https://mainnet.infura.io/v3'}, 'response': {}},
        {'request': {'endpoint': 'http://j.test:3000/ftp'}, 'response': {'status_code': 200}},
    ]  # fmt: skip
    s = _s('\n'.join(json.dumps(f) for f in filas))
    assert ad._katana_urls(s, c) == ['http://j.test:3000/main.js', 'http://j.test:3000/ftp']
    assert ad._rutas_spa(s, c) == [
        'http://j.test:3000/#/administration',
        'http://j.test:3000/#/score-board',
    ]


def test_ffuf_no_cuenta_401_ni_security_txt_como_expuestos():
    import json as _json

    lineas = [
        {'url': 'http://a.test/admin', 'status': 401},
        {'url': 'http://a.test/.well-known/security.txt', 'status': 200},
        {'url': 'http://a.test/metrics', 'status': 200},
    ]
    s = ad.Salida(0, '\n'.join(_json.dumps(x) for x in lineas), '', {}, None, [], [])
    hs = ad.FFUF.parsear(s, None)
    assert [h.url for h in hs] == ['http://a.test/metrics']
