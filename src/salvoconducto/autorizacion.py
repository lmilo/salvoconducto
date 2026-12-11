"""Autorización: carga, hash canónico, validación de completitud y requisitos legales.

El hash canónico (SHA-256 sobre JSON canónico RFC 8785, sin `documento_firmado`) ata la
prueba técnica de control al CONTENIDO firmado: si alguien amplía el alcance en el YAML,
el hash cambia y el token publicado por el cliente deja de servir.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import secrets
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import rfc8785
import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from salvoconducto.catalogo import Catalogo
from salvoconducto.models import REQUISITOS, Autorizacion, Problema
from salvoconducto.red import normalizar_host

PENDIENTE = '<COMPLETAR'
VIGENCIA_CERTIFICADO = timedelta(days=30)


def cargar(path: Path) -> Autorizacion:
    return Autorizacion.model_validate(yaml.safe_load(path.read_text(encoding='utf-8')))


def guardar(a: Autorizacion, path: Path) -> None:
    data = a.model_dump(mode='json', exclude_none=True)
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding='utf-8')


def hash_canonico(a: Autorizacion) -> str:
    data = a.model_dump(mode='json', exclude={'documento_firmado'})
    return hashlib.sha256(rfc8785.dumps(data)).hexdigest()


def nuevo_id(hoy: date | None = None) -> str:
    hoy = hoy or datetime.now(UTC).date()
    return f'AUT-{hoy:%Y%m%d}-{secrets.token_hex(3)}'


def sha256_archivo(p: Path) -> str:
    h = hashlib.sha256()
    with p.open('rb') as f:
        for bloque in iter(lambda: f.read(1 << 16), b''):
            h.update(bloque)
    return h.hexdigest()


# ---------------------------------------------------------------- requisitos

Predicado = Callable[[Autorizacion, str, list[str]], bool]


def _activos_exactos(a: Autorizacion, _t: str, _p: list[str]) -> bool:
    return all('*' not in x.host for x in a.alcance.incluidos)


def _tecnica_explicita(a: Autorizacion, t: str, _p: list[str]) -> bool:
    return t in a.tecnicas.permitidas


def _ventana_horaria(a: Autorizacion, _t: str, _p: list[str]) -> bool:
    return bool(a.calendario.horario)


def _firmante(a: Autorizacion, _t: str, _p: list[str]) -> bool:
    f = a.firmante
    if f.facultad == 'representante_legal':
        return f.certificado is not None
    return bool(f.poder_anexo)


def _revocacion(a: Autorizacion, _t: str, _p: list[str]) -> bool:
    return bool(a.contactos.emergencia) and len(a.contactos.procedimiento_parada.strip()) >= 20


def _aprobacion_proveedor(a: Autorizacion, _t: str, proveedores: list[str]) -> bool:
    aprobados = {x.proveedor for x in a.aprobaciones_proveedor}
    return all(p in aprobados for p in proveedores)


REQ: dict[str, Predicado] = {
    'activos_exactos': _activos_exactos,
    'tecnica_explicita': _tecnica_explicita,
    'ventana_horaria': _ventana_horaria,
    'firmante_con_facultad': _firmante,
    'procedimiento_revocacion': _revocacion,
    'contrato_transmision': lambda a, t, p: a.datos.contrato_transmision,
    'cuentas_prueba': lambda a, t, p: bool(a.cuentas_prueba),
    'ritmo': lambda a, t, p: 'ritmo_max_rps' in a.calendario.model_fields_set,
    'revision_abogado': lambda a, t, p: a.revision_abogado,
    'aprobacion_proveedor': _aprobacion_proveedor,
    'lista_destinatarios': lambda a, t, p: bool(a.destinatarios_aprobados),
    'respaldo_previo': lambda a, t, p: bool(a.respaldo_previo),
    'consentimiento_suplantado': lambda a, t, p: bool(a.consentimiento_suplantado),
}
assert set(REQ) == set(REQUISITOS), 'cada requisito necesita su predicado'


def requisitos_de(
    cat: Catalogo, tecnica_id: str, jurisdicciones: list[str]
) -> dict[str, list[str]]:
    """{requisito: [quién lo exige]} uniendo técnica y normas de todas las jurisdicciones."""
    t = cat.tecnicas[tecnica_id]
    out: dict[str, list[str]] = {r: [f'técnica {t.id}'] for r in t.requiere_nombrar}
    for n in cat.normas_de(tecnica_id, jurisdicciones):
        for r in n.la_autorizacion_debe_nombrar:
            out.setdefault(r, []).append(n.id)
        if n.riesgo_residual in ('alto', 'bloqueado'):
            out.setdefault('revision_abogado', []).append(f'{n.id} (riesgo {n.riesgo_residual})')
    if t.riesgo in ('alto', 'bloqueado'):
        out.setdefault('revision_abogado', []).append(f'técnica {t.id} (riesgo {t.riesgo})')
    return out


def requisitos_faltantes(
    a: Autorizacion, cat: Catalogo, tecnica_id: str, proveedores: list[str] | None = None
) -> list[str]:
    faltan = []
    for req, quien in requisitos_de(cat, tecnica_id, a.jurisdicciones).items():
        pred = REQ.get(req)
        if pred is None or not pred(a, tecnica_id, proveedores or []):
            faltan.append(f'{req} (lo exige {", ".join(quien)})')
    return faltan


# ---------------------------------------------------------------- validación


def _pendientes(obj, ruta: str = '') -> list[str]:
    if isinstance(obj, str):
        return [ruta] if PENDIENTE in obj else []
    if isinstance(obj, dict):
        return [x for k, v in obj.items() for x in _pendientes(v, f'{ruta}.{k}' if ruta else k)]
    if isinstance(obj, list):
        return [x for i, v in enumerate(obj) for x in _pendientes(v, f'{ruta}[{i}]')]
    return []


def validar(
    a: Autorizacion,
    cat: Catalogo,
    ahora: datetime | None = None,
    dir_encargo: Path | None = None,
    borrador: bool = False,
) -> list[Problema]:
    """Errores bloquean la compuerta. `borrador=True` omite lo que solo existe tras firmar."""
    ahora = ahora or datetime.now(UTC)
    P: list[Problema] = []

    def err(campo: str, msg: str) -> None:
        P.append(Problema(campo=campo, mensaje=msg))

    def aviso(campo: str, msg: str) -> None:
        P.append(Problema(campo=campo, mensaje=msg, gravedad='aviso'))

    for campo in _pendientes(a.model_dump(mode='json')):
        err(campo, 'campo sin completar')

    # jurisdicciones
    if not a.jurisdicciones:
        err('jurisdicciones', 'declara al menos una jurisdicción')
    for j in a.jurisdicciones:
        if j not in cat.jurisdicciones:
            err('jurisdicciones', f'jurisdicción sin catálogo: {j}')

    # firmante
    f = a.firmante
    if f.facultad == 'representante_legal':
        if f.certificado is None:
            err('firmante.certificado', 'falta el certificado de existencia y representación legal')
        elif ahora.date() - f.certificado.fecha_expedicion > VIGENCIA_CERTIFICADO:
            aviso('firmante.certificado', 'el certificado tiene más de 30 días: pide uno reciente')
        if f.limite_cuantia:
            aviso(
                'firmante.limite_cuantia',
                'hay límite estatutario inscrito: revisa que el contrato no lo supere (C. Co. art. 196)',
            )
    else:
        if not f.poder_anexo:
            err('firmante.poder_anexo', 'el apoderado debe anexar el poder (C. Co. art. 837)')
        elif dir_encargo and not (dir_encargo / 'anexos' / f.poder_anexo).exists():
            err('firmante.poder_anexo', f'no está el archivo anexos/{f.poder_anexo}')

    # alcance
    if not a.alcance.incluidos:
        err('alcance.incluidos', 'el alcance está vacío')
    hosts = [x.host for x in a.alcance.incluidos]
    if len(set(hosts)) != len(hosts):
        err('alcance.incluidos', 'hay hosts repetidos')
    for x in a.alcance.incluidos:
        if '*' in x.host:
            err('alcance.incluidos', f'{x.host}: no se aceptan comodines; lista cada host')
        try:
            ipaddress.ip_address(x.host)
            err(
                'alcance.incluidos',
                f'{x.host}: una IP no se puede probar con token; declara el host',
            )
        except ValueError:
            pass
        if any(p < 1 or p > 65535 for p in x.puertos):
            err('alcance.incluidos', f'{x.host}: puerto fuera de rango')
    for ex in a.alcance.excluidos:
        if ex.split('/', 1)[0] in hosts and '/' not in ex:
            aviso('alcance.excluidos', f'{ex} está incluido y excluido: manda la exclusión')
    for h in a.alcance.ip_dedicada:
        if normalizar_host(h) not in hosts:
            err('alcance.ip_dedicada', f'{h} no está en el alcance')

    # técnicas
    try:
        permitidas = cat.expandir(a.tecnicas.permitidas, incluir_apagadas=False)
        explicitas_a = {t for t in a.tecnicas.permitidas if t in cat.tecnicas}
        permitidas |= explicitas_a
    except KeyError as e:
        err('tecnicas.permitidas', str(e))
        permitidas = set()
    try:
        prohibidas = cat.expandir(a.tecnicas.prohibidas, incluir_apagadas=True)
    except KeyError as e:
        err('tecnicas.prohibidas', str(e))
        prohibidas = set()
    if permitidas & prohibidas:
        aviso(
            'tecnicas',
            f'permitidas y prohibidas a la vez (manda la prohibición): {sorted(permitidas & prohibidas)}',
        )
    for t in sorted(permitidas - prohibidas):
        for falta in requisitos_faltantes(a, cat, t):
            if falta.startswith('aprobacion_proveedor'):
                continue  # depende del host; se evalúa en el plan
            # Nombrada a mano: es un error. Entró por un prefijo: el plan la excluirá.
            if t in a.tecnicas.permitidas:
                err(f'tecnicas.{t}', f'falta {falta}')
            else:
                aviso(f'tecnicas.{t}', f'quedará fuera del plan: falta {falta}')

    # calendario
    c = a.calendario
    try:
        ZoneInfo(c.zona_horaria)
    except ZoneInfoNotFoundError:
        err('calendario.zona_horaria', f'zona horaria desconocida: {c.zona_horaria}')
    for nombre, v in (('desde', c.desde), ('hasta', c.hasta)):
        if v.tzinfo is None:
            err(
                f'calendario.{nombre}',
                'la fecha debe llevar zona horaria (p. ej. 2027-01-10T08:00:00-05:00)',
            )
    if c.desde.tzinfo and c.hasta.tzinfo:
        if c.hasta <= c.desde:
            err('calendario', 'la ventana termina antes de empezar')
        if c.hasta < ahora:
            err('calendario.hasta', 'la autorización ya venció')
        if c.hasta - c.desde > timedelta(days=180):
            aviso('calendario', 'ventana de más de 180 días: conviene renovarla por fases')
    for i, fr in enumerate(c.horario):
        if fr.hasta <= fr.desde:
            err(
                f'calendario.horario[{i}]',
                'la franja termina antes de empezar (no cruces medianoche: usa dos franjas)',
            )
    if c.ritmo_max_rps <= 0 or c.ritmo_max_rps > 50:
        err('calendario.ritmo_max_rps', 'ritmo fuera de rango (0 < rps ≤ 50)')

    # contactos y datos
    if not a.contactos.emergencia:
        err('contactos.emergencia', 'falta al menos un contacto de emergencia')
    if len(a.contactos.procedimiento_parada.strip()) < 20:
        err(
            'contactos.procedimiento_parada',
            'describe cómo se detienen las pruebas (canal y tiempo)',
        )
    if 'CO' in a.jurisdicciones and not a.datos.contrato_transmision:
        err(
            'datos.contrato_transmision',
            'en Colombia el auditor es Encargado: anexa el contrato de transmisión (Decreto 1074, art. 2.2.2.25.5.2)',
        )

    # firma pactada
    try:
        raw = base64.b64decode(a.firma_pactada.llave_publica, validate=True)
        if len(raw) != 32:
            raise ValueError
    except ValueError:
        err('firma_pactada.llave_publica', 'llave pública Ed25519 inválida')

    # documento firmado
    if not borrador:
        d = a.documento_firmado
        if d is None:
            err('documento_firmado', 'falta el documento firmado por el cliente')
        elif dir_encargo is not None:
            p = dir_encargo / d.archivo
            if not p.exists():
                err('documento_firmado.archivo', f'no está {d.archivo}')
            elif sha256_archivo(p) != d.sha256:
                err('documento_firmado.sha256', 'el archivo firmado no coincide con su hash')
            if d.tipo_firma == 'manuscrita' and not d.verificacion:
                err(
                    'documento_firmado.verificacion',
                    'firma manuscrita: registra la declaración del operador',
                )
    return P


def errores(ps: list[Problema]) -> list[Problema]:
    return [p for p in ps if p.gravedad == 'error']


# ---------------------------------------------------------------- borrador y documento


def esqueleto(auth_id: str, llave_publica: str, idioma: str = 'es') -> str:
    c = PENDIENTE + '>'
    return f"""# Autorización para pruebas de seguridad. Completa cada {c} y valida con:
#   salvoconducto autorizacion validar {auth_id} --borrador
# Plantilla: debe revisarla un abogado antes de usarla en un caso real.
version: 1
id: {auth_id}
idioma: {idioma}
jurisdicciones: [CO]
partes:
  cliente: {{razon_social: "{c}", id_tributario: "{c}", pais: CO, correo: "{c}"}}
  auditor: {{razon_social: "{c}", id_tributario: "{c}", pais: CO, correo: "{c}"}}
firmante:
  nombre: "{c}"
  documento: "{c}"
  cargo: "{c}"
  facultad: representante_legal        # o apoderado (con poder_anexo)
  certificado: {{numero: "{c}", fecha_expedicion: 2000-01-01}}
alcance:
  incluidos:
    - {{host: "{c}", puertos: [443], entorno: produccion}}
  excluidos: []
  ip_dedicada: []
tecnicas:
  # Una por una: la ley exige técnica nombrada (art. 269A); los prefijos ('vuln.*') no la cubren.
  permitidas: [descubrimiento.tecnologias, descubrimiento.rutas, tls.escaneo, vuln.plantillas_no_intrusivas, vuln.dast_pasivo]
  prohibidas: []
calendario:
  desde: 2000-01-01T08:00:00-05:00
  hasta: 2000-01-31T18:00:00-05:00
  zona_horaria: America/Bogota
  horario:
    - {{dias: [lun, mar, mie, jue, vie], desde: "08:00", hasta: "18:00"}}
  ritmo_max_rps: 2
contactos:
  emergencia:
    - {{nombre: "{c}", canal: telefono, valor: "{c}"}}
  procedimiento_parada: "{c}"
datos:
  contrato_transmision: true
  pais_almacenamiento: CO
  retencion_bitacora_dias: 1825
  borrado_evidencia_al_cierre: true
  reporte_incidentes: "{c}"
  entrega_reporte: "{c}"
firma_pactada:
  algoritmo: ed25519
  llave_publica: {llave_publica}
revision_abogado: false
"""


def renderizar(a: Autorizacion, cat: Catalogo, plantilla: str = 'autorizacion') -> str:
    j = a.jurisdicciones[0].lower()
    carpeta = (cat.raiz or Path('.')) / 'jurisdicciones' / j / 'plantillas'
    env = Environment(
        loader=FileSystemLoader(str(carpeta)), undefined=StrictUndefined, autoescape=False
    )
    tpl = env.get_template(f'{plantilla}.{a.idioma}.md.j2')
    return tpl.render(a=a, tecnicas=cat.tecnicas, hash_documento=hash_canonico(a))
