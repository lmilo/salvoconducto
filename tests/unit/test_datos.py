"""Integridad de los datos legales: cada YAML de técnicas, normas, jurisdicciones y
proveedores valida contra su modelo, las referencias cruzadas existen y las plantillas se
renderizan sin variables indefinidas. Si algo de esto falla, el guardián decidiría permisos
con un catálogo roto.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from salvoconducto import contacto
from salvoconducto.models import Autorizacion, Jurisdiccion, Norma, Proveedor, Tecnica

RAIZ = Path(__file__).resolve().parents[2]
F_TECNICAS = sorted((RAIZ / 'tecnicas').glob('*.yaml'))
F_NORMAS = sorted((RAIZ / 'jurisdicciones').glob('*/normas/*.yaml'))
F_JURIS = sorted((RAIZ / 'jurisdicciones').glob('*/jurisdiccion.yaml'))
F_PROVEEDORES = sorted((RAIZ / 'proveedores').glob('*.yaml'))
VARIABLES_MENSAJE = {
    'activo': 'a.test',
    'tecnica': 't',
    'autorizacion_id': 'AUT-1',
    'vence': 'mañana',
}


def _cargar(f: Path) -> dict:
    data = yaml.safe_load(f.read_text(encoding='utf-8'))
    assert isinstance(data, dict), f
    return data


def _rel(f: Path) -> str:
    return str(f.relative_to(RAIZ))


@pytest.fixture(scope='module')
def tecnicas() -> dict[str, Tecnica]:
    return {t.id: t for t in (Tecnica.model_validate(_cargar(f)) for f in F_TECNICAS)}


@pytest.fixture(scope='module')
def normas() -> dict[str, Norma]:
    return {n.id: n for n in (Norma.model_validate(_cargar(f)) for f in F_NORMAS)}


@pytest.fixture(scope='module')
def proveedores() -> dict[str, Proveedor]:
    return {p.id: p for p in (Proveedor.model_validate(_cargar(f)) for f in F_PROVEEDORES)}


# ---------------------------------------------------------------- cada archivo valida


def test_hay_datos():
    assert len(F_TECNICAS) >= 30
    assert len(F_NORMAS) >= 30
    assert {f.parent.name for f in F_JURIS} == {'co', 'us', 'gb', 'int'}
    assert len(F_PROVEEDORES) >= 20


@pytest.mark.parametrize('f', F_TECNICAS, ids=_rel)
def test_tecnica_valida(f):
    t = Tecnica.model_validate(_cargar(f))
    assert t.id == f.stem
    assert set(t.nombre) == set(t.descripcion) == {'es', 'en'}


@pytest.mark.parametrize('f', F_NORMAS, ids=_rel)
def test_norma_valida(f):
    n = Norma.model_validate(_cargar(f))
    assert n.id == f.stem
    assert n.jurisdiccion == f.parents[1].name.upper()
    assert set(n.mensaje_previo) == {'es', 'en'}
    for idioma, texto in n.mensaje_previo.items():
        # Solo las cuatro variables pactadas; una llave de más rompe el mensaje en tiempo real.
        texto.format(**VARIABLES_MENSAJE)
        if n.estado_verificacion != 'verificado':
            assert ('verificad' if idioma == 'es' else 'verified') in texto, (n.id, idioma)


@pytest.mark.parametrize('f', F_JURIS, ids=_rel)
def test_jurisdiccion_valida(f):
    j = Jurisdiccion.model_validate(_cargar(f))
    assert j.id == f.parent.name.upper()


@pytest.mark.parametrize('f', F_PROVEEDORES, ids=_rel)
def test_proveedor_valido(f):
    p = Proveedor.model_validate(_cargar(f))
    assert p.id == f.stem
    assert 'dos.*' in p.tecnicas_prohibidas
    for c in p.deteccion.cabeceras:
        re.compile(c.patron)


# ---------------------------------------------------------------- referencias cruzadas


def test_normas_de_tecnicas_existen(tecnicas, normas):
    for t in tecnicas.values():
        for cc, ids in t.normas.items():
            for nid in ids:
                assert nid in normas, f'{t.id}: norma {nid} no existe'
                assert normas[nid].jurisdiccion == cc, f'{t.id}: {nid} no es de {cc}'


def test_tecnicas_de_normas_simetricas(tecnicas, normas):
    for n in normas.values():
        for tid in n.tecnicas:
            assert tid in tecnicas, f'{n.id}: técnica {tid} no existe'
            assert n.id in tecnicas[tid].normas.get(n.jurisdiccion, []), f'{n.id} ↔ {tid}'
    for t in tecnicas.values():
        for ids in t.normas.values():
            for nid in ids:
                assert t.id in normas[nid].tecnicas, f'{t.id} ↔ {nid}'


def test_prohibidas_de_proveedores_existen(tecnicas, proveedores):
    for p in proveedores.values():
        for pat in p.tecnicas_prohibidas:
            if pat.endswith('.*'):
                assert any(tid.startswith(pat[:-1]) for tid in tecnicas), f'{p.id}: {pat}'
            else:
                assert pat in tecnicas, f'{p.id}: {pat}'


# ---------------------------------------------------------------- reglas del catálogo


def test_reglas_de_nivel_y_riesgo(tecnicas):
    for t in tecnicas.values():
        if t.nivel == 5:
            assert t.estado_defecto == 'A', t.id
        if t.estado_defecto == 'P':
            assert t.nivel <= 1, t.id
        if t.riesgo in ('alto', 'bloqueado'):
            assert 'revision_abogado' in t.requiere_nombrar, t.id
    for tid in ('descubrimiento.puertos', 'descubrimiento.dns_enum', 'tls.escaneo'):
        assert tecnicas[tid].prohibida_en_ip_compartida, tid
    assert tecnicas['red.interceptacion'].riesgo == 'alto'


def test_proveedores_restrictivos(proveedores):
    for pid in ('shopify', 'wix', 'squarespace', 'github-pages', 'hosting-compartido-cpanel'):
        assert proveedores[pid].pruebas_activas == 'prohibidas', pid
        assert proveedores[pid].ip_compartida, pid
    for pid in ('fastly', 'akamai', 'netlify', 'wpvip', 'salesforce'):
        assert proveedores[pid].pruebas_activas == 'con_aprobacion', pid
    for pid in ('google-workspace', 'microsoft-365'):
        assert proveedores[pid].pruebas_activas == 'prohibidas', pid


# ---------------------------------------------------------------- plantillas


def _autorizacion(completa: bool) -> Autorizacion:
    base = {
        'id': 'AUT-20270110-abcdef',
        'jurisdicciones': ['CO'],
        'partes': {
            'cliente': {
                'razon_social': 'Cliente S.A.S.',
                'id_tributario': '900.000.000-1',
                'pais': 'CO',
            },
            'auditor': {'razon_social': 'Auditor', 'id_tributario': '1.000.000', 'pais': 'CO'},
        },
        'firmante': {
            'nombre': 'Ana Pérez',
            'documento': 'CC 1',
            'cargo': 'Gerente',
            'facultad': 'representante_legal',
            'certificado': {'numero': '123', 'fecha_expedicion': '2027-01-05'},
        },
        'alcance': {'incluidos': [{'host': 'app.cliente.test'}]},
        'tecnicas': {'permitidas': ['pasivo.*', 'descubrimiento.*', 'vuln.*']},
        'calendario': {'desde': '2027-01-10T08:00:00-05:00', 'hasta': '2027-01-20T18:00:00-05:00'},
        'contactos': {
            'emergencia': [{'nombre': 'Soporte', 'canal': 'telefono', 'valor': '+57 300 000 0000'}],
            'procedimiento_parada': 'Llamar al soporte; detención en menos de 5 minutos.',
        },
        'datos': {
            'contrato_transmision': True,
            'pais_almacenamiento': 'CO',
            'retencion_bitacora_dias': 1825,
            'reporte_incidentes': 'el cliente',
            'entrega_reporte': 'cifrado',
        },
        'firma_pactada': {'llave_publica': 'MCowBQYDK2VwAyEA' + 'A' * 43 + '='},
    }
    if completa:
        base.update(
            {
                'idioma': 'en',
                'firmante': {
                    'nombre': 'Ana Pérez',
                    'documento': 'CC 1',
                    'cargo': 'Apoderada',
                    'facultad': 'apoderado',
                    'poder_anexo': 'poder.pdf',
                    'limite_cuantia': '100 SMMLV sin acta de junta',
                },
                'alcance': {
                    'incluidos': [
                        {'host': 'app.cliente.test', 'puertos': [443, 8443], 'notas': 'API'},
                        {'host': 'staging.cliente.test', 'entorno': 'staging'},
                    ],
                    'excluidos': ['app.cliente.test/admin/*'],
                    'ip_dedicada': ['app.cliente.test'],
                },
                'tecnicas': {
                    'permitidas': [
                        'pasivo.*',
                        'auth.credenciales',
                        'red.interceptacion',
                        'no.existe',
                    ],
                    'prohibidas': ['dos.*', 'explotacion.escritura'],
                },
                'calendario': {
                    'desde': '2027-01-10T08:00:00-05:00',
                    'hasta': '2027-01-20T18:00:00-05:00',
                    'horario': [{'dias': ['lun', 'mar'], 'desde': '08:00', 'hasta': '18:00'}],
                },
                'datos': {
                    'contrato_transmision': False,
                    'pais_almacenamiento': 'US',
                    'retencion_bitacora_dias': 365,
                    'borrado_evidencia_al_cierre': False,
                    'reporte_incidentes': 'el cliente',
                    'entrega_reporte': 'cifrado',
                },
                'cuentas_prueba': [
                    {
                        'rol': 'admin',
                        'host': 'app.cliente.test',
                        'usuario_env': 'U',
                        'clave_env': 'C',
                    },
                ],
                'aprobaciones_proveedor': [{'proveedor': 'fastly', 'referencia': 'TICKET-1'}],
                'destinatarios_aprobados': ['equipo@cliente.test'],
                'respaldo_previo': 'Respaldo del 2027-01-09.',
                'consentimiento_suplantado': 'Consentimiento anexo.',
            }
        )
    return Autorizacion.model_validate(base)


@pytest.fixture(scope='module')
def env_co() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(RAIZ / 'jurisdicciones' / 'co' / 'plantillas')),
        undefined=StrictUndefined,
        autoescape=False,
    )


@pytest.mark.parametrize('completa', [False, True])
@pytest.mark.parametrize('plantilla', ['autorizacion', 'contrato-transmision'])
@pytest.mark.parametrize('idioma', ['es', 'en'])
def test_plantillas_co(env_co, tecnicas, plantilla, idioma, completa):
    a = _autorizacion(completa)
    texto = env_co.get_template(f'{plantilla}.{idioma}.md.j2').render(
        a=a,
        tecnicas=tecnicas,
        hash_documento='f' * 64,
    )
    aviso = 'debe revisarla un abogado' if idioma == 'es' else 'a lawyer must review it'
    assert aviso in texto
    assert 'f' * 64 in texto and a.id in texto
    if plantilla == 'autorizacion':
        assert 'Decreto 2364' in texto or 'Decree 2364' in texto
        assert a.firma_pactada.llave_publica in texto
        assert f'sc1-{a.id}-' in texto
        if completa:
            # Sin revisión de abogado, la técnica de riesgo alto queda señalada.
            assert '`red.interceptacion`' in texto.split('## 12')[1]
            assert 'no.existe' in texto


OBSERVACIONES = [
    {'que': 'El dominio no publica una política DMARC', 'fuente': 'registro DNS público'},
    {'que': 'El certificado TLS vence en pocos días', 'fuente': 'crt.sh'},
]


@pytest.mark.parametrize('idioma', ['es', 'en'])
@pytest.mark.parametrize(
    'plantilla,tipo', [('primer-contacto', 'contacto'), ('aviso-gratuito', 'aviso')]
)
def test_plantillas_contacto(plantilla, tipo, idioma):
    env = Environment(
        loader=FileSystemLoader(str(RAIZ / 'plantillas' / 'contacto')),
        undefined=StrictUndefined,
        autoescape=False,
    )
    texto = env.get_template(f'{plantilla}.{idioma}.md.j2').render(
        negocio='Panadería Ejemplo',
        remitente='Ana Auditora, ana@auditora.test',
        observaciones=OBSERVACIONES,
        canal='el contacto de su security.txt',
    )
    assert contacto.revisar(texto, tipo) == []
    assert all(o['fuente'] in texto for o in OBSERVACIONES)
    if idioma == 'es':
        # Trato a la empresa en plural; nunca segunda persona singular.
        assert not re.search(r'\b(usted|tú|tu|tus|te|ti|contigo|vos)\b', texto, re.I)


@pytest.mark.parametrize(
    'jur,citas',
    [
        ('US', ['Computer Fraud and Abuse Act', 'FTC Act', 'E-SIGN Act', 'California Penal Code']),
        (
            'GB',
            [
                'Computer Misuse Act 1990, s.17(5)',
                'Information Commissioner',
                'UK GDPR art. 33',
                'Electronic Communications Act 2000',
            ],
        ),
    ],
)
def test_plantilla_autorizacion_us_gb(tecnicas, jur, citas):
    from salvoconducto import autorizacion as autz
    from salvoconducto.catalogo import catalogo

    base = {
        'id': f'AUT-20261212-0000{jur.lower()}',
        'jurisdicciones': [jur],
        'idioma': 'en',
        'partes': {
            'cliente': {'razon_social': 'Client', 'id_tributario': '1', 'pais': jur},
            'auditor': {'razon_social': 'Auditor', 'id_tributario': '2', 'pais': jur},
        },
        'firmante': {
            'nombre': 'Jane Doe',
            'documento': 'P1',
            'cargo': 'CISO',
            'facultad': 'representante_legal',
            'certificado': {'numero': 'R9', 'fecha_expedicion': '2026-12-01'},
        },
        'alcance': {'incluidos': [{'host': 'app.client.test', 'puertos': [443]}]},
        'tecnicas': {'permitidas': ['descubrimiento.rutas', 'authz.idor']},
        'calendario': {
            'desde': '2026-12-12T00:00:00+00:00',
            'hasta': '2026-12-19T00:00:00+00:00',
            'zona_horaria': 'UTC',
        },
        'contactos': {
            'emergencia': [{'nombre': 'SOC', 'canal': 'correo', 'valor': 'soc@x'}],
            'procedimiento_parada': 'Email the SOC; testing stops within minutes.',
        },
        'datos': {
            'contrato_transmision': True,
            'pais_almacenamiento': jur,
            'retencion_bitacora_dias': 30,
            'reporte_incidentes': 'the client',
            'entrega_reporte': 'encrypted',
        },
        'firma_pactada': {'llave_publica': 'MCowBQYDK2VwAyEA' + 'A' * 43 + '='},
    }
    a = Autorizacion.model_validate(base)
    md = autz.renderizar(a, catalogo())
    assert 'a lawyer must review it' in md or 'a solicitor must review it' in md
    assert a.id in md and f'sc1-{a.id}-' in md and a.firma_pactada.llave_publica in md
    for c in citas:
        assert c in md, (jur, c)
