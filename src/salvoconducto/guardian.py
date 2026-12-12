"""Guardián de alcance: convierte una autorización validada en un PLAN cerrado y decide,
acción por acción, si se puede ejecutar.

El plan fija, por host: las IP resueltas una sola vez (anti DNS rebinding), la cadena
CNAME y los proveedores detectados, si la IP es compartida, los puertos y las técnicas
que sobreviven a la autorización, a la ley y a la política del proveedor. Cada técnica
excluida lleva su motivo, que va al reporte.

`decidir` es la única puerta: ningún adaptador de herramienta corre sin un permitido.
"""

from __future__ import annotations

import contextlib
import fnmatch
import ipaddress
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import rfc8785
from pydantic import BaseModel, Field

from salvoconducto import llaves, red
from salvoconducto.autorizacion import hash_canonico, requisitos_faltantes
from salvoconducto.catalogo import Catalogo
from salvoconducto.control import EstadoControl
from salvoconducto.models import Autorizacion, Franja

# La prueba de control debe haberse revalidado hace menos de esto antes de actuar.
FRESCURA_CONTROL = timedelta(minutes=15)
PUERTOS_WEB = [80, 443]
_DIAS = ['lun', 'mar', 'mie', 'jue', 'vie', 'sab', 'dom']


class ObjetivoPlan(BaseModel):
    host: str
    dominio: str
    entorno: str
    ips: list[str]
    cadena_cname: list[str] = Field(default_factory=list)
    proveedores: dict[str, list[str]] = Field(default_factory=dict)
    compartida: bool = False
    puertos: list[int]
    rutas: list[str]
    tecnicas: list[str]
    excluidas: dict[str, str] = Field(default_factory=dict)


class Plan(BaseModel):
    auth_id: str
    auth_hash: str
    creado: datetime
    jurisdicciones: list[str]
    idioma: str
    desde: datetime
    hasta: datetime
    zona_horaria: str
    horario: list[Franja]
    ritmo_max_rps: float
    concurrencia_max: int
    objetivos: list[ObjetivoPlan]
    hosts_excluidos: dict[str, str] = Field(default_factory=dict)
    exclusiones_ruta: list[str] = Field(default_factory=list)
    llave_publica: str | None = None
    firma: str | None = None

    def objetivo(self, host: str) -> ObjetivoPlan | None:
        try:
            h = red.normalizar_host(host)
        except ValueError:
            return None
        return next((o for o in self.objetivos if o.host == h), None)

    def bytes_canonicos(self) -> bytes:
        return rfc8785.dumps(self.model_dump(mode='json', exclude={'firma'}))


class Decision(BaseModel):
    permitido: bool
    motivo: str
    host: str
    tecnica: str
    ip: str | None = None
    avisos_legales: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------- construcción del plan


def _excluido(host: str, patrones: list[str]) -> str | None:
    for p in patrones:
        if '/' in p:
            continue  # exclusión de ruta: se aplica en decidir()
        if fnmatch.fnmatchcase(host, p.lower()):
            return p
    return None


def construir_plan(
    a: Autorizacion,
    cat: Catalogo,
    resolver: red.Resolver = red.resolver_dns,
    es_publica: Callable[[red.IP], bool] = red.ip_global,
    laboratorio: dict[str, list[str]] | None = None,
    rangos_extra: dict[str, list[str]] | None = None,
    ahora: datetime | None = None,
) -> Plan:
    """`laboratorio`: host -> IP de contenedores que la CLI levantó y verificó por la API
    de Docker. Es la ÚNICA vía para que un objetivo con IP no global entre al plan."""
    ahora = ahora or datetime.now(UTC)
    laboratorio = laboratorio or {}
    permitidas = cat.expandir(a.tecnicas.permitidas, incluir_apagadas=False)
    permitidas |= {t for t in a.tecnicas.permitidas if t in cat.tecnicas}
    prohibidas = cat.expandir(a.tecnicas.prohibidas, incluir_apagadas=True)
    candidatas = sorted(permitidas - prohibidas)
    aprobados = {x.proveedor for x in a.aprobaciones_proveedor}

    objetivos: list[ObjetivoPlan] = []
    fuera: dict[str, str] = {}
    for act in a.alcance.incluidos:
        if pat := _excluido(act.host, a.alcance.excluidos):
            fuera[act.host] = f'excluido por la autorización ({pat})'
            continue

        if act.entorno == 'laboratorio':
            ips = laboratorio.get(act.host)
            if not ips:
                fuera[act.host] = 'laboratorio sin contenedor verificado por la CLI'
                continue
            res = red.Resolucion(host=act.host)
        else:
            if act.host in laboratorio:
                fuera[act.host] = (
                    'un host de laboratorio no puede declararse como producción o staging'
                )
                continue
            res = resolver(act.host)
            if res.error:
                fuera[act.host] = f'no resuelve: {res.error}'
                continue
            no_globales = [str(ip) for ip in res.ips if not es_publica(ip)]
            if no_globales:
                fuera[act.host] = (
                    f'resuelve a IP no global {no_globales}: posible rebinding o error de DNS'
                )
                continue
            ips = sorted({str(ip) for ip in res.ips})

        provs = cat.detectar_proveedores(
            res.cadena_cname, [ipaddress.ip_address(i) for i in ips], rangos_extra=rangos_extra
        )
        compartida = (
            any(cat.proveedores[p].ip_compartida for p in provs)
            and act.host not in a.alcance.ip_dedicada
        )
        tecnicas: list[str] = []
        excluidas: dict[str, str] = {}
        for tid in candidatas:
            motivo = _motivo_exclusion(a, cat, tid, provs, compartida, aprobados)
            if motivo is None:
                tecnicas.append(tid)
            else:
                excluidas[tid] = motivo
        for tid in sorted(prohibidas):
            excluidas.setdefault(tid, 'prohibida por la autorización')
        puertos = (
            sorted(set(act.puertos) & set(PUERTOS_WEB)) if compartida else sorted(set(act.puertos))
        )
        objetivos.append(
            ObjetivoPlan(
                host=act.host,
                dominio=red.dominio_registrable(act.host),
                entorno=act.entorno,
                ips=ips,
                cadena_cname=res.cadena_cname,
                proveedores=provs,
                compartida=compartida,
                puertos=puertos,
                rutas=act.rutas,
                tecnicas=tecnicas,
                excluidas=excluidas,
            )
        )

    c = a.calendario
    return Plan(
        auth_id=a.id,
        auth_hash=hash_canonico(a),
        creado=ahora,
        jurisdicciones=a.jurisdicciones,
        idioma=a.idioma,
        desde=c.desde,
        hasta=c.hasta,
        zona_horaria=c.zona_horaria,
        horario=c.horario,
        ritmo_max_rps=c.ritmo_max_rps,
        concurrencia_max=c.concurrencia_max,
        objetivos=objetivos,
        hosts_excluidos=fuera,
        exclusiones_ruta=[p for p in a.alcance.excluidos if '/' in p],
    )


def _motivo_exclusion(
    a: Autorizacion,
    cat: Catalogo,
    tid: str,
    provs: dict[str, list[str]],
    compartida: bool,
    aprobados: set[str],
) -> str | None:
    t = cat.tecnicas[tid]
    if not t.ejecutor:
        return 'fuera del alcance de la herramienta: no tiene ejecutor en la CLI'
    if t.prohibida_en_ip_compartida and compartida:
        return 'IP compartida (CDN, constructor u hosting compartido): esta técnica tocaría a otros clientes'
    if t.nivel >= 2:
        for pid in provs:
            p = cat.proveedores[pid]
            ref = f'{p.nombre} ({p.url_politica or "sin política publicada"})'
            if p.pruebas_activas == 'prohibidas':
                return f'la política de {ref} no permite pruebas activas'
            if cat.coincide(tid, p.tecnicas_prohibidas):
                return f'la política de {ref} prohíbe esta técnica'
            if p.pruebas_activas == 'con_aprobacion' and pid not in aprobados:
                return (
                    f'{ref} exige aprobación escrita previa: regístrala en aprobaciones_proveedor'
                )
    for n in cat.normas_de(tid, a.jurisdicciones):
        if n.riesgo_residual == 'bloqueado':
            return f'{n.id}: riesgo bloqueado, ninguna autorización lo cubre'
    faltan = requisitos_faltantes(a, cat, tid, list(provs))
    if faltan:
        return 'la autorización no nombra: ' + '; '.join(faltan)
    return None


def firmar_plan(plan: Plan, llave) -> Plan:
    plan.llave_publica = llaves.publica_b64(llave)
    plan.firma = llaves.firmar(llave, plan.bytes_canonicos())
    return plan


def plan_integro(plan: Plan) -> bool:
    return bool(plan.firma and plan.llave_publica) and llaves.verificar(
        plan.llave_publica, plan.bytes_canonicos(), plan.firma
    )


# ---------------------------------------------------------------- decisión


def en_ventana(plan: Plan, ahora: datetime) -> str | None:
    if ahora < plan.desde:
        return f'la ventana empieza el {plan.desde.isoformat()}'
    if ahora >= plan.hasta:
        return f'la autorización venció el {plan.hasta.isoformat()}'
    if plan.horario:
        local = ahora.astimezone(ZoneInfo(plan.zona_horaria))
        dia, hora = _DIAS[local.weekday()], local.time()
        if not any(dia in f.dias and f.desde <= hora < f.hasta for f in plan.horario):
            return f'fuera del horario pactado ({local:%a %H:%M} {plan.zona_horaria})'
    return None


def _ruta_permitida(ruta: str, host: str, rutas: list[str], exclusiones: list[str]) -> str | None:
    if not any(fnmatch.fnmatchcase(ruta, r) for r in rutas):
        return f'la ruta {ruta} no está en el alcance de {host}'
    for ex in exclusiones:
        h, _, patron = ex.partition('/')
        if fnmatch.fnmatchcase(host, h.lower()) and fnmatch.fnmatchcase(ruta, '/' + patron):
            return f'la ruta {ruta} está excluida ({ex})'
    return None


def decidir(
    plan: Plan,
    a: Autorizacion,
    cat: Catalogo,
    control: EstadoControl | None,
    host: str,
    tecnica: str,
    ahora: datetime | None = None,
    ip: str | None = None,
    puerto: int | None = None,
    ruta: str | None = None,
) -> Decision:
    ahora = ahora or datetime.now(UTC)

    def no(motivo: str) -> Decision:
        return Decision(permitido=False, motivo=motivo, host=host, tecnica=tecnica, ip=ip)

    if not plan_integro(plan):
        return no('el plan no está firmado o fue alterado')
    if plan.auth_hash != hash_canonico(a):
        return no('la autorización cambió después de armar el plan')
    if tecnica not in cat.tecnicas:
        return no(f'técnica desconocida: {tecnica}')
    t = cat.tecnicas[tecnica]
    if not t.ejecutor:
        return no('fuera del alcance de la herramienta: no tiene ejecutor en la CLI')
    if t.nivel >= 2:
        if control is None or control.hash != plan.auth_hash or control.verificado_en is None:
            return no('falta la prueba técnica de control vigente para esta autorización')
        if ahora - control.verificado_en > FRESCURA_CONTROL:
            return no('la prueba de control no se revalidó antes de esta corrida')
    if (m := en_ventana(plan, ahora)) is not None:
        return no(m)
    o = plan.objetivo(host)
    if o is None:
        if host in plan.hosts_excluidos:
            return no(f'{host} excluido del plan: {plan.hosts_excluidos[host]}')
        return no(f'{host} no está en el alcance')
    if t.nivel >= 2 and control is not None and o.host not in control.verificaciones:
        return no(f'la prueba de control no cubre {o.host}')
    if tecnica not in o.tecnicas:
        return no(o.excluidas.get(tecnica, 'técnica no autorizada para este host'))
    if ip is not None and ip not in o.ips:
        return no(f'la IP {ip} no es la fijada para {o.host} {o.ips}: posible rebinding')
    if puerto is not None and puerto not in o.puertos:
        return no(f'el puerto {puerto} no está en el alcance de {o.host}')
    if ruta is not None and (m := _ruta_permitida(ruta, o.host, o.rutas, plan.exclusiones_ruta)):
        return no(m)

    avisos = []
    for n in cat.normas_de(tecnica, plan.jurisdicciones):
        msg = n.mensaje_previo.get(plan.idioma) or next(iter(n.mensaje_previo.values()))
        with contextlib.suppress(KeyError, IndexError):
            msg = msg.format(
                activo=o.host,
                tecnica=tecnica,
                autorizacion_id=plan.auth_id,
                vence=plan.hasta.isoformat(),
            )
        if n.estado_verificacion != 'verificado':
            msg += ' [referencia no verificada]'
        avisos.append(f'{n.id}: {msg}')
    return Decision(
        permitido=True,
        motivo='dentro del plan firmado',
        host=o.host,
        tecnica=tecnica,
        ip=ip or o.ips[0],
        avisos_legales=avisos,
    )
