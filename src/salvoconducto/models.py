"""Modelos de datos. Los YAML de `tecnicas/`, `proveedores/` y `jurisdicciones/` y el
`autorizacion.yml` de cada encargo se validan contra estas clases: si un campo falta o
sobra, la carga falla (extra='forbid'), porque un error de tipeo en un YAML legal no
puede convertirse en un permiso silencioso.
"""

from __future__ import annotations

from datetime import date, datetime, time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Estricto(BaseModel):
    model_config = ConfigDict(extra='forbid')


# ---------------------------------------------------------------- catálogo de técnicas

Nivel = Literal[0, 1, 2, 3, 4, 5]
EstadoDefecto = Literal['P', 'C', 'A']  # pasiva | tras la compuerta | apagada salvo que se nombre
Riesgo = Literal['bajo', 'medio', 'alto', 'bloqueado']

# Lo que una norma o técnica puede exigir que la autorización nombre. Cada clave tiene un
# predicado en `requisitos.py`; una clave desconocida se trata como NO cumplida.
REQUISITOS = (
    'activos_exactos',
    'tecnica_explicita',
    'ventana_horaria',
    'firmante_con_facultad',
    'procedimiento_revocacion',
    'contrato_transmision',
    'cuentas_prueba',
    'ritmo',
    'revision_abogado',
    'aprobacion_proveedor',
    'lista_destinatarios',
    'respaldo_previo',
    'consentimiento_suplantado',
)


class Tecnica(Estricto):
    id: str  # familia.nombre, p. ej. descubrimiento.puertos
    nombre: dict[str, str]  # {es: ..., en: ...}
    nivel: Nivel
    estado_defecto: EstadoDefecto
    riesgo: Riesgo = 'medio'
    descripcion: dict[str, str]
    protocolos: list[Literal['dns', 'http', 'tls', 'tcp', 'smtp', 'terceros', 'humano']]
    prohibida_en_ip_compartida: bool = False
    simulacro: bool = True  # tiene modo que imprime sin enviar
    ejecutor: bool = (
        True  # la CLI sabe correrla; si no, se rechaza aunque la nombre la autorización
    )
    requiere_nombrar: list[str] = Field(default_factory=list)
    normas: dict[str, list[str]] = Field(default_factory=dict)  # {CO: [co-cp-269a], ...}

    @field_validator('requiere_nombrar')
    @classmethod
    def _requisitos_conocidos(cls, v: list[str]) -> list[str]:
        malos = [r for r in v if r not in REQUISITOS]
        if malos:
            raise ValueError(f'requisitos desconocidos: {malos}')
        return v

    @property
    def familia(self) -> str:
        return self.id.split('.', 1)[0]


# ---------------------------------------------------------------- normas


class Fuente(Estricto):
    url: str
    consultado: date
    corte_fuente: date | None = None
    nota: str | None = None


class IngredienteAutorizacion(Estricto):
    literal: str | None = None
    tipo: Literal['autorizacion_titular', 'orden_judicial', 'consentimiento_partes', 'ninguno']
    quien_autoriza: Literal[
        'titular_sistema', 'responsable_datos', 'operador_red', 'proveedor_infra', 'ninguno'
    ]


class Vigencia(Estricto):
    desde: date | None = None
    hasta: date | None = None
    ultima_revision: date


class Norma(Estricto):
    id: str
    jurisdiccion: str  # ISO 3166-1 alfa-2 o INT
    tipo: Literal['penal', 'administrativo', 'civil', 'tratado', 'politica_fiscal', 'comercial']
    instrumento: str
    titulo_oficial: str
    resumen: str  # escrito por nosotros
    ingrediente_autorizacion: IngredienteAutorizacion
    pena: str | None = None
    tecnicas: list[str] = Field(default_factory=list)
    la_autorizacion_debe_nombrar: list[str] = Field(default_factory=list)
    riesgo_residual: Riesgo = 'medio'
    notas_riesgo: str | None = None
    jurisprudencia: list[dict[str, str]] = Field(default_factory=list)
    fuentes: list[Fuente]
    estado_verificacion: Literal['verificado', 'parcial', 'nv']
    vigencia: Vigencia
    revisar_cada_dias: int = 180
    mensaje_previo: dict[
        str, str
    ]  # {es: ..., en: ...} con {activo} {tecnica} {autorizacion_id} {vence}

    @field_validator('la_autorizacion_debe_nombrar')
    @classmethod
    def _requisitos_conocidos(cls, v: list[str]) -> list[str]:
        malos = [r for r in v if r not in REQUISITOS]
        if malos:
            raise ValueError(f'requisitos desconocidos: {malos}')
        return v


class Jurisdiccion(Estricto):
    id: str
    nombre: dict[str, str]
    idiomas: list[str]
    firmantes_validos: list[str]
    prueba_facultad: str
    autoridad_datos: str | None = None
    plazo_incidentes: str | None = None
    notas: str | None = None
    fuentes: list[Fuente] = Field(default_factory=list)


# ---------------------------------------------------------------- proveedores


class Cabecera(Estricto):
    nombre: str
    patron: str  # regex, sin distinguir mayúsculas
    documentada: bool = False


class Deteccion(Estricto):
    cname_sufijos: list[str] = Field(default_factory=list)
    ns_sufijos: list[str] = Field(default_factory=list)
    rangos_url: list[str] = Field(default_factory=list)  # JSON/CSV oficiales (se cachean)
    rangos: list[str] = Field(default_factory=list)  # CIDR estáticos de respaldo
    cabeceras: list[Cabecera] = Field(default_factory=list)


class Proveedor(Estricto):
    id: str
    nombre: str
    categoria: Literal['nube', 'cdn', 'paas', 'constructor', 'hosting_compartido', 'correo', 'saas']
    deteccion: Deteccion
    url_politica: str | None
    fecha_verificacion: date
    estado_verificacion: Literal['verificado', 'parcial', 'nv']
    # permitidas: sin aviso; con_aprobacion: exige aprobación escrita del proveedor;
    # prohibidas: ninguna técnica de nivel >= 2 contra activos alojados ahí.
    pruebas_activas: Literal['permitidas', 'con_aprobacion', 'prohibidas']
    tecnicas_prohibidas: list[str] = Field(default_factory=list)  # ids o prefijos 'dos.*'
    ip_compartida: bool = False
    quien_autoriza: str = 'dueño de la cuenta'
    condiciones: list[str] = Field(default_factory=list)
    notas: str | None = None
    revisar_cada_dias: int = 180


# ---------------------------------------------------------------- autorización


class Parte(Estricto):
    razon_social: str
    id_tributario: str
    pais: str
    domicilio: str | None = None
    correo: str | None = None


class Certificado(Estricto):
    numero: str
    fecha_expedicion: date
    entidad: str = 'Cámara de Comercio'


class Firmante(Estricto):
    nombre: str
    documento: str
    cargo: str
    facultad: Literal['representante_legal', 'apoderado']
    certificado: Certificado | None = None
    poder_anexo: str | None = None  # archivo en anexos/
    limite_cuantia: str | None = None


class Activo(Estricto):
    host: str
    rutas: list[str] = Field(default_factory=lambda: ['/*'])
    puertos: list[int] = Field(default_factory=lambda: [80, 443])
    entorno: Literal['produccion', 'staging', 'laboratorio'] = 'produccion'
    notas: str | None = None

    @field_validator('host')
    @classmethod
    def _host_normalizado(cls, v: str) -> str:
        from salvoconducto.red import normalizar_host

        return normalizar_host(v)


class Alcance(Estricto):
    incluidos: list[Activo]
    excluidos: list[str] = Field(default_factory=list)  # hosts o host/ruta con comodín
    ip_dedicada: list[str] = Field(default_factory=list)  # hosts cuya IP el cliente confirma propia


class Tecnicas(Estricto):
    permitidas: list[str]  # ids exactos o prefijos 'descubrimiento.*' (nunca abren las 'A')
    prohibidas: list[str] = Field(default_factory=list)


class Franja(Estricto):
    dias: list[Literal['lun', 'mar', 'mie', 'jue', 'vie', 'sab', 'dom']]
    desde: time
    hasta: time


class Calendario(Estricto):
    desde: datetime
    hasta: datetime
    zona_horaria: str = 'America/Bogota'
    horario: list[Franja] = Field(default_factory=list)  # vacío = todo el día
    ritmo_max_rps: float = 2.0
    concurrencia_max: int = 2


class Contacto(Estricto):
    nombre: str
    canal: Literal['telefono', 'correo', 'whatsapp', 'otro']
    valor: str


class Contactos(Estricto):
    emergencia: list[Contacto]
    procedimiento_parada: str


class Datos(Estricto):
    contrato_transmision: bool
    pais_almacenamiento: str
    retencion_bitacora_dias: int
    borrado_evidencia_al_cierre: bool = True
    reporte_incidentes: str
    entrega_reporte: str


class CuentaPrueba(Estricto):
    rol: str
    host: str
    usuario_env: str  # nombre de variable de entorno; nunca el valor
    clave_env: str


class AprobacionProveedor(Estricto):
    proveedor: str
    referencia: str  # número de ticket o correo de aprobación
    archivo: str | None = None


class FirmaPactada(Estricto):
    algoritmo: Literal['ed25519'] = 'ed25519'
    llave_publica: str  # base64 raw


class DocumentoFirmado(Estricto):
    archivo: str
    sha256: str
    tipo_firma: Literal['digital', 'manuscrita']
    verificacion: str | None = None  # resultado de pyHanko o declaración del operador


class Autorizacion(Estricto):
    version: Literal[1] = 1
    id: str
    idioma: Literal['es', 'en'] = 'es'
    jurisdicciones: list[str]
    partes: dict[Literal['cliente', 'auditor'], Parte]
    firmante: Firmante
    alcance: Alcance
    tecnicas: Tecnicas
    calendario: Calendario
    contactos: Contactos
    datos: Datos
    firma_pactada: FirmaPactada
    cuentas_prueba: list[CuentaPrueba] = Field(default_factory=list)
    aprobaciones_proveedor: list[AprobacionProveedor] = Field(default_factory=list)
    destinatarios_aprobados: list[str] = Field(default_factory=list)  # ingeniería social
    respaldo_previo: str | None = None
    consentimiento_suplantado: str | None = None
    revision_abogado: bool = False
    # Se completa DESPUÉS de firmar; no entra en el hash canónico.
    documento_firmado: DocumentoFirmado | None = None


class Problema(BaseModel):
    campo: str
    mensaje: str
    gravedad: Literal['error', 'aviso'] = 'error'
