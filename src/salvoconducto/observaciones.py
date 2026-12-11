"""Análisis determinista del prospecto: convierte lo que dieron las fuentes pasivas en
observaciones. No hace ninguna petición. Las de `aviso_gratuito=True` se avisan gratis,
antes y por separado de cualquier oferta (principio 3 del brief)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from salvoconducto.pasivo import Observacion, Prospecto

SUFIJOS_TAKEOVER = (
    # Servicios donde un CNAME colgante suele poder reclamarse (can-i-take-over-xyz, CC-BY-4.0).
    's3.amazonaws.com',
    's3-website',
    'herokuapp.com',
    'herokudns.com',
    'github.io',
    'azurewebsites.net',
    'cloudapp.net',
    'cloudapp.azure.com',
    'trafficmanager.net',
    'blob.core.windows.net',
    'ghost.io',
    'surge.sh',
    'bitbucket.io',
    'helpscoutdocs.com',
    'readme.io',
    'wordpress.com',
    'pantheonsite.io',
    'zendesk.com',
    'elasticbeanstalk.com',
)
_NOMBRES_SENSIBLES = re.compile(
    r'(^|[.-])(dev|staging|stg|test|qa|admin|jenkins|grafana|kibana|vpn|intranet)([.-]|$)'
)


def _txt(dns: dict, clave: str) -> list[str]:
    return [x.strip('"').replace('" "', '') for x in dns.get(clave, [])]


def analizar(p: Prospecto) -> list[Observacion]:
    obs: list[Observacion] = []
    d = p.dominio
    dns = p.fuentes.get('dns') or {}

    def o(id_, titulo, sev, fuente, evidencia, aviso=False):
        obs.append(Observacion(id_, titulo, sev, fuente, evidencia, aviso))

    # ---- correo
    if dns:
        spf = [t for t in _txt(dns, f'{d} TXT') if t.lower().startswith('v=spf1')]
        if not spf:
            o(
                'correo.spf_ausente',
                'El dominio no publica SPF',
                'media',
                'DNS público',
                f'{d} TXT sin v=spf1',
            )
        elif len(spf) > 1:
            o(
                'correo.spf_multiple',
                'Hay más de un registro SPF (inválido según RFC 7208)',
                'media',
                'DNS público',
                f'{len(spf)} registros',
            )
        elif re.search(r'(^|\s)\+all\b', spf[0]):
            o(
                'correo.spf_todo',
                'SPF autoriza a cualquier servidor (+all)',
                'alta',
                'DNS público',
                'termina en +all',
            )
        dmarc = [t for t in _txt(dns, f'_dmarc.{d} TXT') if t.lower().startswith('v=dmarc1')]
        if not dmarc:
            o(
                'correo.dmarc_ausente',
                'Sin política DMARC: se puede suplantar el dominio en correos',
                'media',
                'DNS público',
                f'_dmarc.{d} sin registro',
            )
        elif re.search(r'\bp=none\b', dmarc[0], re.I):
            o(
                'correo.dmarc_none',
                'DMARC en modo solo monitoreo (p=none)',
                'baja',
                'DNS público',
                'p=none',
            )
        mx = [
            m for m in dns.get(f'{d} MX', []) if m.strip() not in ('0 .', '0 . ')
        ]  # MX nulo (RFC 7505)
        if mx and not _txt(dns, f'_mta-sts.{d} TXT'):
            o(
                'correo.mta_sts',
                'Sin MTA-STS: el correo entrante puede degradarse a texto plano',
                'info',
                'DNS público',
                'sin _mta-sts',
            )
        if not dns.get(f'{d} CAA'):
            o(
                'dns.caa',
                'Sin registro CAA (cualquier autoridad puede emitir certificados)',
                'info',
                'DNS público',
                'sin CAA',
            )
        if not dns.get(f'{d} DS'):
            o(
                'dns.dnssec',
                'El dominio no usa DNSSEC',
                'info',
                'DNS público',
                'sin DS en la zona padre',
            )

    # ---- visitante
    for host, v in (p.fuentes.get('visitante') or {}).items():
        st = v.get('security_txt') or {}
        if st.get('estado') != 200:
            o(
                'divulgacion.security_txt',
                f'{host} no publica security.txt (canal para reportar fallas)',
                'baja',
                'security.txt',
                f'estado {st.get("estado")}',
            )
        else:
            exp = (st.get('campos') or {}).get('expires', [None])[0]
            try:
                if exp and datetime.fromisoformat(exp.replace('Z', '+00:00')) < datetime.now(UTC):
                    o(
                        'divulgacion.security_txt_vencido',
                        f'El security.txt de {host} está vencido',
                        'baja',
                        'security.txt',
                        f'Expires {exp}',
                    )
            except ValueError:
                pass
        saltos = (v.get('portada') or {}).get('saltos') or []
        if saltos:
            cab = saltos[-1].get('cabeceras', {})
            if saltos[-1].get('estado') == 200:
                if 'strict-transport-security' not in cab:
                    o(
                        'cabeceras.hsts',
                        f'{host} no exige HTTPS en el navegador (falta HSTS)',
                        'media',
                        'portada',
                        'sin Strict-Transport-Security',
                    )
                csp = cab.get('content-security-policy', '')
                if not csp:
                    o(
                        'cabeceras.csp',
                        f'{host} no tiene política de contenido (CSP)',
                        'media',
                        'portada',
                        'sin Content-Security-Policy',
                    )
                if 'x-content-type-options' not in cab:
                    o(
                        'cabeceras.nosniff',
                        f'{host} sin X-Content-Type-Options',
                        'baja',
                        'portada',
                        'falta nosniff',
                    )
                if 'x-frame-options' not in cab and 'frame-ancestors' not in csp:
                    o(
                        'cabeceras.clickjacking',
                        f'{host} se puede incrustar en otros sitios (clickjacking)',
                        'baja',
                        'portada',
                        'sin X-Frame-Options ni frame-ancestors',
                    )
            for k in ('server', 'x-powered-by', 'x-aspnet-version'):
                if re.search(r'\d+\.\d+', cab.get(k, '')):
                    o(
                        'cabeceras.version',
                        f'{host} revela versiones de software en las cabeceras',
                        'baja',
                        'portada',
                        f'cabecera {k}',
                    )
                    break
        t = v.get('tls') or {}
        if t.get('valido') is False:
            o(
                'tls.invalido',
                f'El certificado de {host} no es válido para los navegadores',
                'alta',
                'TLS',
                t.get('error', ''),
            )
        elif t.get('version') in ('TLSv1', 'TLSv1.1'):
            o(
                'tls.version',
                f'{host} negocia una versión de TLS obsoleta',
                'media',
                'TLS',
                t['version'],
            )
        if t.get('vence'):
            try:
                dias = (
                    parsedate_to_datetime(t['vence'].replace('  ', ' ')) - datetime.now(UTC)
                ).days
            except (TypeError, ValueError):
                dias = None
            if dias is not None and dias < 21:
                o(
                    'tls.vence',
                    f'El certificado de {host} vence en {dias} días',
                    'media',
                    'TLS',
                    t['vence'],
                )

    # ---- índices de terceros
    ct = p.fuentes.get('ct') or {}
    if ct.get('total'):
        sens = [n for n in ct.get('nombres', []) if _NOMBRES_SENSIBLES.search(n.removesuffix(d))]
        o(
            'superficie.subdominios',
            f'{ct["total"]} nombres públicos en los registros de certificados',
            'info',
            'Certificate Transparency',
            f'{len(sens)} parecen entornos internos o de prueba',
        )
    for c in p.fuentes.get('colgantes') or []:
        o(
            'dns.cname_colgante',
            'Un subdominio apunta a un servicio que ya no existe (posible toma de control)',
            'alta',
            'DNS público',
            f'{c["nombre"]} → {c["destino"]} (NXDOMAIN)',
            aviso=True,
        )
    wb = p.fuentes.get('wayback') or {}
    if wb.get('sensibles'):
        o(
            'exposicion.archivo_historico',
            'Un índice público guardó copias de archivos que suelen tener secretos o respaldos',
            'alta',
            'Wayback Machine (CDX)',
            f'{len(wb["sensibles"])} URL',
            aviso=True,
        )
    for ip, h in ((p.fuentes.get('shodan') or {}).get('hosts') or {}).items():
        if h.get('vulns'):
            o(
                'exposicion.cve_indice',
                'Un índice público asocia vulnerabilidades conocidas a un servidor (por versión, sin confirmar)',
                'media',
                'Shodan',
                f'{ip}: {len(h["vulns"])} CVE',
            )
    wr = p.fuentes.get('web_risk') or {}
    if wr.get('threat'):
        o(
            'reputacion.lista_negra',
            'Google marca el sitio como peligroso para los visitantes',
            'critica',
            'Google Web Risk',
            ','.join(wr['threat'].get('threatTypes', [])),
            aviso=True,
        )
    for pid, ev in p.proveedores.items():
        o(
            f'proveedor.{pid}',
            f'Parte del sitio vive en {pid}: su política limita qué se puede probar',
            'info',
            'detección',
            ev[0],
        )
    return obs
