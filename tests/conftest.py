"""Fixtures compartidas: un catálogo mínimo sintético (independiente de los YAML reales),
una autorización completa y un resolvedor falso. Las IP 'públicas' de las pruebas son de
los rangos de documentación (RFC 5737): nunca se contacta a nadie."""

from __future__ import annotations

import ipaddress
from datetime import UTC, date, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from salvoconducto import llaves, red
from salvoconducto.catalogo import Catalogo
from salvoconducto.models import (
    Autorizacion,
    Deteccion,
    Jurisdiccion,
    Norma,
    Proveedor,
    Tecnica,
)

HOY = date(2027, 1, 12)
AHORA = datetime(2027, 1, 12, 15, 0, tzinfo=UTC)  # martes 10:00 en Bogotá
TESTNET = [ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24')]


def es_publica_prueba(ip) -> bool:
    """En pruebas, TEST-NET hace de internet pública; lo demás se clasifica normal."""
    return any(ip in n for n in TESTNET) or red.ip_global(ip)


def _t(
    id_, nivel, estado='C', riesgo='medio', compartida=False, req=None, normas=None, ejecutor=True
):
    return Tecnica(
        id=id_,
        nombre={'es': id_},
        nivel=nivel,
        estado_defecto=estado,
        riesgo=riesgo,
        descripcion={'es': id_},
        protocolos=['http'],
        prohibida_en_ip_compartida=compartida,
        requiere_nombrar=req or [],
        normas=normas or {},
        ejecutor=ejecutor,
    )


@pytest.fixture
def cat() -> Catalogo:
    c = Catalogo()
    for t in [
        _t('pasivo.get_portada', 1, 'P', 'bajo'),
        _t('descubrimiento.rutas', 2, normas={'CO': ['co-cp-269a']}),
        _t(
            'descubrimiento.puertos',
            2,
            compartida=True,
            req=['ritmo'],
            normas={'CO': ['co-cp-269a']},
        ),
        _t('vuln.plantillas_no_intrusivas', 3, normas={'CO': ['co-cp-269a']}),
        _t('auth.credenciales', 4, req=['cuentas_prueba', 'tecnica_explicita']),
        _t('dos.estres', 5, 'A', 'alto', req=['tecnica_explicita', 'aprobacion_proveedor']),
        _t('red.interceptacion', 5, 'A', 'alto', normas={'CO': ['co-cp-269c']}),
    ]:
        c.tecnicas[t.id] = t
    c.jurisdicciones['CO'] = Jurisdiccion(
        id='CO',
        nombre={'es': 'Colombia'},
        idiomas=['es'],
        firmantes_validos=['representante_legal'],
        prueba_facultad='certificado',
    )
    base_norma = dict(
        jurisdiccion='CO',
        tipo='penal',
        instrumento='Ley 599 de 2000',
        ingrediente_autorizacion={
            'tipo': 'autorizacion_titular',
            'quien_autoriza': 'titular_sistema',
        },
        fuentes=[{'url': 'http://www.secretariasenado.gov.co/', 'consultado': '2026-12-10'}],
        estado_verificacion='verificado',
        vigencia={'ultima_revision': '2026-12-10'},
    )
    c.normas['co-cp-269a'] = Norma(
        id='co-cp-269a',
        titulo_oficial='Acceso abusivo',
        resumen='x',
        la_autorizacion_debe_nombrar=['activos_exactos', 'firmante_con_facultad'],
        mensaje_previo={
            'es': 'Vas a tocar {activo} con {tecnica} bajo {autorizacion_id} hasta {vence}.'
        },
        **base_norma,
    )
    c.normas['co-cp-269c'] = Norma(
        id='co-cp-269c',
        titulo_oficial='Interceptación',
        resumen='x',
        riesgo_residual='alto',
        mensaje_previo={'es': 'Interceptación.'},
        **base_norma,
    )
    c.proveedores['shopify'] = Proveedor(
        id='shopify',
        nombre='Shopify',
        categoria='constructor',
        deteccion=Deteccion(cname_sufijos=['myshopify.com']),
        url_politica=None,
        fecha_verificacion=date(2026, 12, 10),
        estado_verificacion='parcial',
        pruebas_activas='prohibidas',
        ip_compartida=True,
    )
    c.proveedores['cdnx'] = Proveedor(
        id='cdnx',
        nombre='CDN X',
        categoria='cdn',
        deteccion=Deteccion(rangos=['203.0.113.0/24']),
        url_politica='https://cdnx.example/pentest',
        fecha_verificacion=date(2026, 12, 10),
        estado_verificacion='verificado',
        pruebas_activas='permitidas',
        tecnicas_prohibidas=['dos.*'],
        ip_compartida=True,
    )
    c.proveedores['fastly-like'] = Proveedor(
        id='fastly-like',
        nombre='Fastly-like',
        categoria='cdn',
        deteccion=Deteccion(cname_sufijos=['fastly.example']),
        url_politica='https://f.example',
        fecha_verificacion=date(2026, 12, 10),
        estado_verificacion='verificado',
        pruebas_activas='con_aprobacion',
        ip_compartida=True,
    )
    return c


@pytest.fixture
def llave() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture
def aut(llave) -> Autorizacion:
    return Autorizacion.model_validate(
        {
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
            'alcance': {
                'incluidos': [
                    {'host': 'app.cliente.test', 'puertos': [443, 8443]},
                    {'host': 'tienda.cliente.test'},
                    {'host': 'cdn.cliente.test'},
                ],
                'excluidos': ['app.cliente.test/admin/*'],
            },
            'tecnicas': {
                'permitidas': ['descubrimiento.*', 'vuln.*', 'pasivo.*'],
                'prohibidas': [],
            },
            'calendario': {
                'desde': '2027-01-10T08:00:00-05:00',
                'hasta': '2027-01-20T18:00:00-05:00',
                'zona_horaria': 'America/Bogota',
                'horario': [
                    {
                        'dias': ['lun', 'mar', 'mie', 'jue', 'vie'],
                        'desde': '08:00',
                        'hasta': '18:00',
                    }
                ],
                'ritmo_max_rps': 2,
            },
            'contactos': {
                'emergencia': [
                    {'nombre': 'Soporte', 'canal': 'telefono', 'valor': '+57 300 000 0000'}
                ],
                'procedimiento_parada': 'Llamar al soporte; detención en menos de 5 minutos.',
            },
            'datos': {
                'contrato_transmision': True,
                'pais_almacenamiento': 'CO',
                'retencion_bitacora_dias': 1825,
                'reporte_incidentes': 'el cliente',
                'entrega_reporte': 'cifrado',
            },
            'firma_pactada': {'llave_publica': llaves.publica_b64(llave)},
        }
    )


DNS_PRUEBA = {
    'app.cliente.test': ([], ['198.51.100.10']),
    'tienda.cliente.test': (['cliente.myshopify.com'], ['198.51.100.20']),
    'cdn.cliente.test': ([], ['203.0.113.5']),
}


def resolver_falso(tabla: dict | None = None):
    tabla = tabla or DNS_PRUEBA

    def _r(host: str) -> red.Resolucion:
        if host not in tabla:
            return red.Resolucion(host=host, error='NXDOMAIN')
        cn, ips = tabla[host]
        return red.Resolucion(
            host=host, cadena_cname=cn, ips=[ipaddress.ip_address(i) for i in ips]
        )

    return _r


@pytest.fixture
def ahora() -> datetime:
    return AHORA


@pytest.fixture
def ahora_menos():
    return lambda **kw: AHORA - timedelta(**kw)
