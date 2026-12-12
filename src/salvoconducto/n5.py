"""Técnicas N5 con ejecutor: `auth.fuerza_bruta` y `explotacion.escritura`.

Las dos corren por la MISMA compuerta, enmascarado y evidencia age que el resto; no abren
ninguna vía de salida nueva. La diferencia es la doble puerta antes de tocar el objetivo:

1. Están apagadas por defecto (estado A): solo corren si la autorización las nombra y trae
   lo que exige `requiere_nombrar` (cuentas de prueba, ritmo, respaldo, revocación…). El
   guardián ya lo comprueba.
2. La primera corrida de cada técnica por encargo es `--simulacro`: imprime lo que haría y
   no envía nada. La corrida real exige `--confirmar <AUTH>` y un hook `ask` del plugin.

Ninguna clave probada ni el contenido escrito salen por pantalla: el hallazgo describe el
hecho («la cuenta X aceptó una clave de la lista»), nunca el secreto.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from salvoconducto import peticiones as pet
from salvoconducto.activo import Motor
from salvoconducto.hallazgos import Hallazgo, RefEvidencia


class N5Error(ValueError):
    """Entrada o estado inválidos para una técnica N5."""


# ---------------------------------------------------------------- entrada


class Peticion(BaseModel):
    model_config = ConfigDict(extra='forbid')
    metodo: Literal['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'] = 'POST'
    url: str
    cuenta: str | None = None
    cabeceras: dict[str, str] = Field(default_factory=dict)
    json_: dict | list | None = Field(default=None, alias='json')
    cuerpo: str | None = None


class Exito(BaseModel):
    model_config = ConfigDict(extra='forbid')
    estado: int = 200
    captura: str | None = None  # un campo presente en el cuerpo JSON = acierto


class FuerzaBruta(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tecnica: str = 'auth.fuerza_bruta'
    cuenta: str  # rol de cuentas_prueba: se mantiene el usuario real, se prueban las claves
    login: Peticion
    exito: Exito = Field(default_factory=Exito)
    claves: str  # archivo del operador, una clave por línea; nunca se imprime
    umbral_bloqueo: int = Field(ge=2)  # intentos que bloquean la cuenta; se prueba hasta uno menos


class Escritura(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tecnica: str = 'explotacion.escritura'
    cuenta: str | None = None
    leer: Peticion  # GET del valor actual (para restaurarlo)
    campo: str  # campo JSON que se escribe y se vuelve a leer
    escribir: Peticion  # PUT/PATCH/DELETE que mete el canario
    revertir: Peticion  # restaura el valor original


def cargar(texto: str) -> FuerzaBruta | Escritura:
    data = yaml.safe_load(texto)
    if not isinstance(data, dict):
        raise N5Error('el archivo debe ser un objeto YAML')
    t = data.get('tecnica')
    try:
        if t == 'auth.fuerza_bruta':
            return FuerzaBruta.model_validate(data)
        if t == 'explotacion.escritura':
            return Escritura.model_validate(data)
    except Exception as ex:  # noqa: BLE001 — error de formato del archivo del operador
        raise N5Error(str(ex)) from ex
    raise N5Error(
        f'técnica N5 sin ejecutor: {t!r} (solo auth.fuerza_bruta y explotacion.escritura)'
    )


# ---------------------------------------------------------------- resultado


@dataclass
class Resultado:
    tecnica: str
    simulacro: bool
    resumen: str
    intentos: int = 0
    exito: bool = False
    hallazgos: list[Hallazgo] = field(default_factory=list)
    lineas: list[str] = field(default_factory=list)  # lo que se mostró (ya sin secretos)


def _guion(p: Peticion, tecnica: str) -> pet.Guion:
    return pet.Guion.model_validate(
        {
            'tecnica': tecnica,
            'peticiones': [
                {
                    k: v
                    for k, v in {
                        'nombre': 'n5',
                        'metodo': p.metodo,
                        'url': p.url,
                        'cuenta': p.cuenta,
                        'cabeceras': p.cabeceras,
                        'json': p.json_,
                        'cuerpo': p.cuerpo,
                    }.items()
                    if v is not None
                }
            ],
        }
    )


# ---------------------------------------------------------------- ejecución


def correr(
    entrada: FuerzaBruta | Escritura,
    m: Motor,
    simulacro: bool,
    pausa: Callable[[float], None] = time.sleep,
) -> Resultado:
    """Punto único: valida la doble puerta y despacha al ejecutor. `m` es el Motor con el
    plan firmado y la compuerta abierta; el guardián de `peticiones` vuelve a decidir cada
    envío, así que aquí no se repite esa lógica."""
    cat = m.cat
    if entrada.tecnica not in cat.tecnicas or not cat.tecnicas[entrada.tecnica].ejecutor:
        raise N5Error(f'{entrada.tecnica} no tiene ejecutor')
    if entrada.tecnica not in m.a.tecnicas.permitidas:
        raise N5Error(f'la autorización no nombra {entrada.tecnica}')
    if isinstance(entrada, FuerzaBruta):
        return _fuerza_bruta(entrada, m, simulacro, pausa)
    return _escritura(entrada, m, simulacro)


def _cuenta_env(m: Motor, rol: str, host: str) -> tuple[str, str]:
    cta = next((c for c in m.a.cuentas_prueba if c.rol == rol), None)
    if cta is None:
        raise N5Error(f'la cuenta {rol} no está en cuentas_prueba')
    if cta.host != host:
        raise N5Error(f'la cuenta {rol} es de {cta.host}, no de {host}')
    return cta.usuario_env, cta.clave_env


def _fuerza_bruta(
    fb: FuerzaBruta, m: Motor, simulacro: bool, pausa: Callable[[float], None]
) -> Resultado:
    host, _, _, _ = pet._host_puerto_ruta(fb.login.url)
    usuario_env, clave_env = _cuenta_env(m, fb.cuenta, host)
    tope = fb.umbral_bloqueo - 1  # nunca llegar al intento que bloquea la cuenta

    archivo = os.path.realpath(fb.claves)
    with open(archivo, encoding='utf-8') as f:
        claves = [ln.rstrip('\n') for ln in f if ln.strip()][:tope]
    if not claves:
        raise N5Error(f'la lista de claves {fb.claves} está vacía')

    rps = m.plan.ritmo_max_rps or 1.0
    r = Resultado(
        fb.tecnica,
        simulacro,
        resumen=f'fuerza bruta a {fb.cuenta}@{host}: {len(claves)} claves, tope {tope}, {rps:g} rps',
    )
    if simulacro:
        r.lineas = [
            r.resumen,
            f'[simulacro] se probarían {len(claves)} claves de la lista; '
            'no se envió ninguna petición.',
        ]
        m.b.anotar(
            'simulacro', objetivo=host, tecnica=fb.tecnica, nota=f'fuerza bruta {fb.cuenta}',
            intentos=len(claves),
        )  # fmt: skip
        return r

    if not m.c.corriendo():
        raise N5Error('la compuerta no está abierta')
    m.c.aplicar(m.plan)
    usuario = os.environ.get(usuario_env)
    if not usuario:
        raise N5Error(f'falta la variable {usuario_env} en el entorno')

    for i, clave in enumerate(claves, 1):
        entorno = {**os.environ, usuario_env: usuario, clave_env: clave}
        g = _guion(fb.login, fb.tecnica)
        g.peticiones[0].cuenta = fb.cuenta
        [resp] = pet.ejecutar(g, m.plan, m.a, m.cat, m.control, m.c, m.b, m.boveda, entorno=entorno)
        r.intentos = i
        if not resp.permitido:
            raise N5Error(f'la compuerta bloqueó el intento: {resp.motivo}')
        if _acierto(resp, fb.exito):
            r.exito = True
            r.lineas.append(f'intento {i}/{len(claves)}: ACIERTO (la clave no se muestra)')
            r.hallazgos = [_hallazgo_fuerza(fb, host, _ref(resp), i)]
            break
        r.lineas.append(f'intento {i}/{len(claves)}: sin acceso')
        if i < len(claves):
            pausa(1.0 / rps)
    if not r.exito:
        r.lineas.append(f'ninguna de las {len(claves)} claves de la lista entró.')
    m.c.ingerir(m.b)
    return r


def _acierto(resp: pet.Respuesta, exito: Exito) -> bool:
    if resp.estado != exito.estado:
        return False
    # El cuerpo va enmascarado, pero el NOMBRE del campo (p. ej. "token") sobrevive: basta
    # para confirmar que la respuesta de éxito trae ese campo, sin ver su valor.
    return exito.captura is None or f'"{exito.captura}"' in (resp.cuerpo or '')


def _ref(resp: pet.Respuesta) -> list[RefEvidencia]:
    if resp.evidencia and resp.sha_evidencia:
        return [RefEvidencia(archivo=resp.evidencia, sha256=resp.sha_evidencia)]
    return []


def _hallazgo_fuerza(fb: FuerzaBruta, host: str, evidencia: list[RefEvidencia], n: int) -> Hallazgo:
    return Hallazgo(
        tecnica=fb.tecnica,
        herramienta='n5.fuerza_bruta',
        host=host,
        url=fb.login.url,
        titulo=f'La cuenta de prueba {fb.cuenta} aceptó una clave débil',
        descripcion=(
            f'En {n} intento(s) bajo el umbral de bloqueo, la cuenta {fb.cuenta} aceptó una '
            'clave de la lista pactada. La clave no se registra; está en la evidencia cifrada.'
        ),
        severidad_herramienta='alta',
        evidencia=evidencia,
    )


def _escritura(es: Escritura, m: Motor, simulacro: bool) -> Resultado:
    host, _, _, _ = pet._host_puerto_ruta(es.escribir.url)
    r = Resultado(
        es.tecnica,
        simulacro,
        resumen=f'escritura reversible en {es.escribir.url} (campo {es.campo})',
    )
    if simulacro:
        r.lineas = [
            r.resumen,
            '[simulacro] se leería el valor actual, se escribiría un canario, se verificaría '
            'y se restauraría el original; no se envió ninguna petición.',
        ]
        m.b.anotar('simulacro', objetivo=host, tecnica=es.tecnica, nota='escritura reversible')
        return r

    if not m.c.corriendo():
        raise N5Error('la compuerta no está abierta')
    m.c.aplicar(m.plan)
    canario = f'salvo-canario-{os.urandom(6).hex()}'

    def envio(p: Peticion, extra: dict | None = None) -> pet.Respuesta:
        g = _guion(p, es.tecnica)
        if extra:  # inyecta el canario sin tocar la URL
            g.peticiones[0].json_ = _poner(g.peticiones[0].json_, es.campo, extra['canario'])
        [resp] = pet.ejecutar(g, m.plan, m.a, m.cat, m.control, m.c, m.b, m.boveda)
        if not resp.permitido:
            raise N5Error(f'la compuerta bloqueó la escritura: {resp.motivo}')
        return resp

    envio(es.leer)
    r.lineas.append('leído el valor actual')
    w = envio(es.escribir, {'canario': canario})
    r.intentos = 1
    r.lineas.append(f'escrito el canario (estado {w.estado})')
    ver = envio(es.leer)
    escribio = canario in ver.cuerpo
    rev = envio(es.revertir)
    revertido = rev.estado in (200, 204)
    r.lineas.append(f'restaurado el original (estado {rev.estado})')
    r.exito = escribio
    if escribio:
        r.hallazgos.append(_hallazgo_escritura(es, host, _ref(w), revertido))
    if not revertido:
        r.hallazgos.append(_no_revertido(es, host))
    m.c.ingerir(m.b)
    return r


def _poner(datos, campo: str, valor: str):
    datos = dict(datos or {})
    datos[campo] = valor
    return datos


def _hallazgo_escritura(
    es: Escritura, host: str, evidencia: list[RefEvidencia], revertido: bool
) -> Hallazgo:
    nota = '' if revertido else ' El valor NO pudo restaurarse (ver hallazgo crítico).'
    return Hallazgo(
        tecnica=es.tecnica,
        herramienta='n5.escritura',
        host=host,
        url=es.escribir.url,
        titulo='Escritura no autorizada aceptada en un recurso del alcance',
        descripcion=(
            f'El recurso {es.escribir.url} aceptó escribir el campo {es.campo} sin la '
            f'autorización que debería exigir.{nota}'
        ),
        severidad_herramienta='alta',
        evidencia=evidencia,
    )


def _no_revertido(es: Escritura, host: str) -> Hallazgo:
    return Hallazgo(
        tecnica=es.tecnica,
        herramienta='n5.escritura',
        host=host,
        url=es.revertir.url,
        titulo='No se pudo restaurar el valor original tras la prueba de escritura',
        descripcion=(
            'La reversión falló: el recurso quedó con el canario. Avisa al contacto del '
            'cliente de inmediato para restaurarlo a mano.'
        ),
        severidad_herramienta='critica',
    )
