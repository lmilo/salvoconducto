import pytest
from conftest import es_publica_prueba, resolver_falso

from salvoconducto import contacto, pasivo
from salvoconducto.observaciones import analizar


def _motor(cat, tabla=None):
    tabla = tabla or {
        'cliente.test': ([], ['198.51.100.1']),
        'www.cliente.test': ([], ['198.51.100.1']),
    }
    return pasivo.Motor(
        'www.cliente.test', cat, resolver=resolver_falso(tabla), es_publica=es_publica_prueba
    )


def test_dominio_registrable_y_hosts(cat):
    m = _motor(cat)
    assert m.dominio == 'cliente.test'
    assert m.hosts_visitante() == ['cliente.test', 'www.cliente.test']


def test_presupuesto_por_host(cat):
    m = _motor(cat)
    m._gastar('security_txt', 'cliente.test')
    with pytest.raises(pasivo.PresupuestoAgotado):
        m._gastar('security_txt', 'cliente.test')
    for _ in range(pasivo.PRESUPUESTO['portada']):
        m._gastar('portada', 'cliente.test')
    with pytest.raises(pasivo.PresupuestoAgotado):
        m._gastar('portada', 'cliente.test')


def test_terceros_es_lista_cerrada(cat):
    m = _motor(cat)
    for url in (
        'https://cliente.test/admin',
        'https://api.censys.io/x',
        'https://evil.crt.sh.attacker.test/',
    ):
        with pytest.raises(PermissionError):
            m._tercero(url)


def test_no_contacta_ip_no_global(cat):
    m = _motor(cat, {'cliente.test': ([], ['10.0.0.1']), 'www.cliente.test': ([], [])})
    assert m.security_txt('cliente.test') == {'estado': 'sin IP global'}
    assert m.tls('cliente.test') == {'estado': 'sin IP global'}
    assert ('security_txt', 'cliente.test') not in m.gastado


def test_observaciones_deterministas():
    p = pasivo.Prospecto(dominio='cliente.test', inicio='x')
    p.fuentes['dns'] = {
        'cliente.test TXT': ['"v=spf1 +all"'],
        'cliente.test MX': ['10 mx.cliente.test.'],
    }
    p.fuentes['visitante'] = {
        'cliente.test': {
            'security_txt': {'estado': 404},
            'portada': {'saltos': [{'estado': 200, 'cabeceras': {'server': 'nginx/1.18.0'}}]},
            'tls': {'valido': False, 'error': 'certificate has expired'},
        }
    }
    p.fuentes['colgantes'] = [{'nombre': 'blog.cliente.test', 'destino': 'cliente.herokuapp.com'}]
    ids = {o.id for o in analizar(p)}
    assert {
        'correo.spf_todo',
        'correo.dmarc_ausente',
        'divulgacion.security_txt',
        'cabeceras.hsts',
        'cabeceras.version',
        'tls.invalido',
        'dns.cname_colgante',
    } <= ids
    assert [o for o in analizar(p) if o.aviso_gratuito][0].id == 'dns.cname_colgante'


BUENO = (
    'Hola, equipo de Cliente S.A.S. Revisando información pública (registros DNS y la cabecera de la portada) '
    'notamos que el dominio no publica DMARC. No hemos hecho ninguna prueba activa ni la haremos sin autorización escrita. '
    'Ofrecemos una auditoría con alcance firmado. Si no les interesa, no volveremos a escribir.'
)


def test_linter_deja_pasar_un_contacto_correcto():
    assert contacto.revisar(BUENO, 'contacto') == []


@pytest.mark.parametrize(
    'malo,regla',
    [
        ('Si no responden en 5 días, publicaremos el hallazgo.', 'plazo_condicionado'),
        ('Tienen 48 horas para contratarnos.', 'plazo_condicionado'),
        ('Podríamos informar a sus clientes sobre esto.', 'amenaza_terceros'),
        ('Encontramos una inyección SQL en el login.', 'detalle_explotable'),
        ('Mire https://cliente.test/admin/backup.zip', 'detalle_explotable'),
        ('El servidor 198.51.100.7 es vulnerable a CVE-2024-12345.', 'detalle_explotable'),
        ('Les compartimos los detalles a cambio de la auditoría.', 'pago_por_detalles'),
    ],
)
def test_linter_bloquea(malo, regla):
    assert regla in {f.regla for f in contacto.revisar(BUENO + ' ' + malo, 'contacto')}


def test_aviso_sin_oferta():
    aviso = 'Les avisamos que un subdominio apunta a un servicio que ya no existe. Recomendamos retirar el registro.'
    assert contacto.revisar(aviso, 'aviso') == []
    assert {
        f.regla for f in contacto.revisar(aviso + ' Podemos enviarles una cotización.', 'aviso')
    } == {'oferta_en_aviso'}


def test_contacto_exige_salida_y_constancia():
    reglas = {f.regla for f in contacto.revisar('Ofrecemos una auditoría.', 'contacto')}
    assert {'falta_salida', 'falta_constancia_pasiva'} <= reglas
