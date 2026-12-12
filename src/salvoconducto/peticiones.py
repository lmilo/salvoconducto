"""`salvoconducto request`: las pruebas que diseña el agente (authz, IDOR, lógica) van como
peticiones GRABADAS en un archivo que ejecuta la CLI, nunca como `curl` (PLAN §1.5).

    tecnica: authz.idor
    peticiones:
      - nombre: login-a
        metodo: POST
        url: http://juice.lab.test:3000/rest/user/login
        cuenta: cliente_a            # rol de cuentas_prueba: la CLI pone {{usuario}} y {{clave}}
        json: {email: '{{usuario}}', password: '{{clave}}'}
        capturar: {token_a: authentication.token}
      - nombre: cesta-ajena
        metodo: GET
        url: http://juice.lab.test:3000/rest/basket/2
        cabeceras: {Authorization: 'Bearer {{var:token_a}}'}

- Cada petición pasa por el guardián (host, puerto, ruta, técnica, ventana) y el método
  por la lista de la técnica; después, la compuerta vuelve a comprobar todo en el proxy.
- Las credenciales salen de variables de entorno (`usuario_env`/`clave_env` de la
  autorización) y entran al contenedor por stdin. Lo capturado vive solo en memoria
  durante el archivo. El agente ve la respuesta enmascarada: nunca una clave ni un token.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from salvoconducto import compuerta as cmp
from salvoconducto import guardian
from salvoconducto.bitacora import Bitacora
from salvoconducto.catalogo import Catalogo
from salvoconducto.control import EstadoControl
from salvoconducto.enmascarar import enmascarar, enmascarar_obj
from salvoconducto.evidencia import Boveda
from salvoconducto.models import Autorizacion

IMAGEN = 'salvoconducto/peticion:0.1.0'
LECTURA = {'GET', 'HEAD', 'OPTIONS'}
MAX_PETICIONES = 50
MUESTRA = 4000  # caracteres de cuerpo que ve el agente
_PLANTILLA = re.compile(r'\{\{\s*(usuario|clave|var:[A-Za-z_][\w]*)\s*\}\}')
_CABECERAS_VISIBLES = {'content-type', 'location', 'set-cookie', 'www-authenticate', 'server'}


class Peticion(BaseModel):
    model_config = ConfigDict(extra='forbid')
    nombre: str = Field(pattern=r'^[\w.-]{1,60}$')
    metodo: Literal['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'] = 'GET'
    url: str
    cuenta: str | None = None
    cabeceras: dict[str, str] = Field(default_factory=dict)
    json_: dict | list | None = Field(default=None, alias='json')
    cuerpo: str | None = None
    capturar: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode='after')
    def _un_cuerpo(self) -> Peticion:
        if self.json_ is not None and self.cuerpo is not None:
            raise ValueError('usa json o cuerpo, no ambos')
        return self


def capturar(spec: str, texto: str, cabeceras: list[list[str]]) -> str:
    """De dónde sale una variable capturada:
      a.b.0            → camino en el cuerpo JSON (por defecto)
      cookie:NOMBRE    → valor de la cookie que puso el servidor (Set-Cookie)
      cabecera:NOMBRE  → valor de una cabecera de la respuesta
      regex:PATRON     → primer grupo del patrón en el cuerpo (p. ej. el token CSRF de un
                         formulario HTML)
    El valor nunca se muestra: solo queda el nombre de la variable."""
    tipo, _, arg = spec.partition(':') if spec.split(':', 1)[0] in _FUENTES else ('json', '', spec)
    if tipo == 'json':
        return str(_extraer(json.loads(texto), arg))
    if tipo == 'cookie':
        for k, v in cabeceras:
            if k.lower() == 'set-cookie':
                nombre, _, resto = v.partition('=')
                if nombre.strip() == arg:
                    return resto.split(';', 1)[0].strip()
        raise KeyError(f'la respuesta no puso la cookie {arg}')
    if tipo == 'cabecera':
        for k, v in cabeceras:
            if k.lower() == arg.lower():
                return v
        raise KeyError(f'la respuesta no trae la cabecera {arg}')
    if len(arg) > 300:
        raise ValueError('patrón demasiado largo')
    m = re.search(arg, texto)
    if m is None or not m.groups():
        raise KeyError('el patrón no encontró nada (o no tiene un grupo)')
    return m.group(1)


_FUENTES = {'json', 'cookie', 'cabecera', 'regex'}


class Guion(BaseModel):
    model_config = ConfigDict(extra='forbid')
    tecnica: str
    peticiones: list[Peticion] = Field(min_length=1, max_length=MAX_PETICIONES)


def cargar(texto: str) -> Guion:
    return Guion.model_validate(yaml.safe_load(texto))


@dataclass
class Respuesta:
    nombre: str
    permitido: bool
    motivo: str = ''
    estado: int | None = None
    cabeceras: dict[str, str] = field(default_factory=dict)
    cuerpo: str = ''
    capturado: list[str] = field(default_factory=list)
    evidencia: str | None = None
    sha_evidencia: str | None = None


def _sustituir(v, valores: dict[str, str]):
    if isinstance(v, str):

        def rep(m: re.Match) -> str:
            clave = m.group(1)
            if clave not in valores:
                raise KeyError(f'no hay valor para {{{{{clave}}}}}')
            return valores[clave]

        return _PLANTILLA.sub(rep, v)
    if isinstance(v, dict):
        return {k: _sustituir(x, valores) for k, x in v.items()}
    if isinstance(v, list):
        return [_sustituir(x, valores) for x in v]
    return v


def _extraer(datos, camino: str):
    for parte in camino.split('.'):
        if isinstance(datos, list) and parte.isdigit():
            datos = datos[int(parte)]
        elif isinstance(datos, dict):
            datos = datos[parte]
        else:
            raise KeyError(camino)
    return datos


def _cabecera(nombre: str, valor: str) -> str:
    """Set-Cookie conserva nombres y atributos (HttpOnly, Secure…), que el agente necesita
    para auditar la sesión, pero nunca el valor."""
    if nombre == 'set-cookie':
        nombre_cookie, _, resto = valor.partition('=')
        _, _, atributos = resto.partition(';')
        return f'{nombre_cookie}=***' + (f';{atributos}' if atributos else '')
    return enmascarar(valor)


def metodo_permitido(tecnica: str, metodo: str) -> bool:
    return metodo in LECTURA or metodo in cmp.METODOS_POR_TECNICA.get(tecnica, [])


def _host_puerto_ruta(url: str) -> tuple[str, int, str, str]:
    u = urlsplit(url)
    if u.scheme not in ('http', 'https') or not u.hostname:
        raise ValueError(f'URL inválida: {url}')
    if u.username or u.password:
        raise ValueError('la URL no puede llevar credenciales')
    puerto = u.port or (443 if u.scheme == 'https' else 80)
    return u.hostname, puerto, u.path or '/', u.scheme


def ejecutar(
    guion: Guion,
    plan: guardian.Plan,
    a: Autorizacion,
    cat: Catalogo,
    control: EstadoControl,
    c: cmp.Compuerta,
    b: Bitacora,
    boveda: Boveda,
    entorno: dict[str, str] | None = None,
    correr=cmp.ejecutar,
    ahora=None,
) -> list[Respuesta]:
    entorno = entorno if entorno is not None else dict(os.environ)
    cuentas = {x.rol: x for x in a.cuentas_prueba}
    variables: dict[str, str] = {}
    out: list[Respuesta] = []
    for p in guion.peticiones:
        sha_evidencia = None
        r = Respuesta(p.nombre, permitido=False)
        out.append(r)
        try:
            # En la URL solo valen variables capturadas: una credencial ahí acabaría en
            # logs del proxy y del servidor.
            if re.search(r'\{\{\s*(usuario|clave)\s*\}\}', p.url):
                raise ValueError('la URL no puede llevar {{usuario}} ni {{clave}}')
            url = _sustituir(p.url, {f'var:{k}': v for k, v in variables.items()})
            host, puerto, ruta, _ = _host_puerto_ruta(url)
        except (ValueError, KeyError) as e:
            r.motivo = str(e)
            continue
        d = guardian.decidir(
            plan, a, cat, control, host, guion.tecnica, ahora=ahora, puerto=puerto, ruta=ruta
        )
        if d.permitido and not metodo_permitido(guion.tecnica, p.metodo):
            d.permitido, d.motivo = False, f'{p.metodo} no está habilitado para {guion.tecnica}'
        valores = {f'var:{k}': v for k, v in variables.items()}
        if d.permitido and p.cuenta is not None:
            cta = cuentas.get(p.cuenta)
            if cta is None:
                d.permitido, d.motivo = False, f'la cuenta {p.cuenta} no está en la autorización'
            elif cta.host != d.host:
                d.permitido, d.motivo = False, f'la cuenta {p.cuenta} es de {cta.host}'
            elif not entorno.get(cta.usuario_env) or not entorno.get(cta.clave_env):
                d.permitido, d.motivo = (
                    False,
                    f'faltan las variables {cta.usuario_env}/{cta.clave_env} en el entorno',
                )
            else:
                valores |= {'usuario': entorno[cta.usuario_env], 'clave': entorno[cta.clave_env]}
        if not d.permitido:
            r.motivo = d.motivo
            b.anotar(
                'bloqueo',
                objetivo=host,
                tecnica=guion.tecnica,
                nota=f'request {p.nombre}',
                metodo=p.metodo,
                motivo_bloqueo=d.motivo,
            )
            continue
        try:
            cabeceras = _sustituir(p.cabeceras, valores)
            cuerpo = None
            if p.json_ is not None:
                cuerpo = json.dumps(_sustituir(p.json_, valores)).encode()
                cabeceras.setdefault('Content-Type', 'application/json')
            elif p.cuerpo is not None:
                cuerpo = _sustituir(p.cuerpo, valores).encode()
        except KeyError as e:
            r.motivo = str(e)
            continue
        entrada = json.dumps(
            {
                'metodo': p.metodo,
                'url': url,
                'cabeceras': cabeceras,
                'cuerpo_b64': base64.b64encode(cuerpo).decode() if cuerpo else None,
            }
        )
        res = correr(c, IMAGEN, [], entrada=entrada, timeout=60)
        try:
            datos = json.loads(res.stdout)
        except json.JSONDecodeError:
            datos = {'error': f'salida {res.returncode}: {res.stderr.strip()[-200:]}'}
        r.permitido = True
        if 'error' in datos:
            r.motivo = enmascarar(datos['error'])
        else:
            texto = base64.b64decode(datos['cuerpo_b64']).decode('utf-8', 'replace')
            r.estado = datos['estado']
            todas = {k.lower(): v for k, v in datos['cabeceras']}
            r.cabeceras = {k: _cabecera(k, v) for k, v in todas.items() if k in _CABECERAS_VISIBLES}
            r.cuerpo = enmascarar(texto[:MUESTRA])
            for nombre, spec in p.capturar.items():
                try:
                    variables[nombre] = capturar(spec, texto, datos['cabeceras'])
                    r.capturado.append(nombre)
                except (json.JSONDecodeError, KeyError, IndexError, ValueError) as e:
                    r.motivo = f'no se pudo capturar {nombre}: {e}'
            transcripcion = json.dumps(
                {
                    'peticion': {
                        'metodo': p.metodo,
                        'url': url,
                        'cabeceras': enmascarar_obj(cabeceras),
                        'cuerpo': enmascarar(cuerpo.decode('utf-8', 'replace')) if cuerpo else None,
                    },
                    'respuesta': {'estado': r.estado, 'cabeceras': todas, 'cuerpo': texto},
                },
                ensure_ascii=False,
                indent=1,
            )
            pieza = boveda.guardar(f'request-{p.nombre}', transcripcion)
            r.evidencia, sha_evidencia = pieza.archivo, pieza.sha256
            r.sha_evidencia = sha_evidencia
        b.anotar(
            'accion',
            objetivo=d.host,
            ip=d.ip,
            tecnica=guion.tecnica,
            herramienta='peticion',
            imagen=IMAGEN,
            nota=f'request {p.nombre}',
            metodo=p.metodo,
            ruta=enmascarar(ruta),
            cuenta=p.cuenta,
            estado=r.estado,
            error=r.motivo or None,
            resultado=sha_evidencia,
            evidencia=r.evidencia,
        )
    c.ingerir(b)
    return out
