"""Lo que el dueño del negocio lee: el resumen en lenguaje llano y la propuesta de
remediación agrupada en paquetes de trabajo, con su prioridad y un rango de horas.

Las horas son una referencia para que el auditor arme su cotización: cada uno ajusta la
tarifa y el rango a su realidad. Ningún texto de aquí promete plazos ni resultados.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from salvoconducto.cobertura import Fila
from salvoconducto.hallazgos import ORDEN_SEVERIDAD, Hallazgo


@dataclass(frozen=True)
class Explicacion:
    riesgo: str  # qué le puede pasar al negocio, sin jerga
    trabajo: str  # qué hay que hacer, en una frase
    responsable: str  # quién suele hacerlo
    horas: tuple[int, int]  # rango orientativo para un sitio pequeño


EXPLICACIONES: dict[str, Explicacion] = {
    'tls.configuracion': Explicacion(
        'Alguien en la misma red (un wifi público, por ejemplo) podría leer o alterar lo que '
        'tus clientes envían, o el navegador podría mostrarles una advertencia que los espante.',
        'Renovar o corregir el certificado y desactivar los protocolos y cifrados viejos.',
        'quien administra el servidor o el hosting',
        (2, 6),
    ),
    'web.cabeceras': Explicacion(
        'Al sitio le faltan protecciones que el navegador aplica gratis; sin ellas, otro '
        'sitio puede incrustar el tuyo o ejecutar código en la sesión de tus clientes.',
        'Configurar las cabeceras de seguridad y los atributos de las cookies.',
        'el equipo de desarrollo',
        (3, 10),
    ),
    'web.exposicion': Explicacion(
        'Hay archivos o páginas internas que cualquiera puede abrir: copias, métricas, '
        'listados o paneles que le dan a un atacante el mapa de tu sistema.',
        'Retirar o proteger con autenticación cada ruta expuesta.',
        'el equipo de desarrollo',
        (2, 8),
    ),
    'web.componentes': Explicacion(
        'El sitio usa piezas de software con fallas públicas conocidas; los atacantes las '
        'buscan de forma automática.',
        'Actualizar los componentes señalados y dejar un proceso para mantenerlos al día.',
        'el equipo de desarrollo',
        (4, 16),
    ),
    'web.secretos_cliente': Explicacion(
        'El código que descarga cualquier visitante trae contraseñas o llaves de servicios: '
        'quien las vea puede usar esos servicios a tu nombre.',
        'Cambiar las llaves expuestas, sacarlas del código público y moverlas al servidor.',
        'el equipo de desarrollo',
        (2, 8),
    ),
    'api.lectura': Explicacion(
        'La API devuelve errores o datos que no corresponden a lo que promete; eso suele '
        'esconder fugas de información.',
        'Ajustar las respuestas de la API a su contrato y validar las entradas.',
        'el equipo de desarrollo',
        (4, 16),
    ),
    'authz.objetos': Explicacion(
        'Un cliente registrado puede ver información de otros clientes solo cambiando un '
        'número en la dirección. Es una fuga de datos personales (Ley 1581).',
        'Comprobar en el servidor, en cada consulta, que el dato pertenece a quien lo pide.',
        'el equipo de desarrollo',
        (4, 24),
    ),
    'auth.sesion': Explicacion(
        'El inicio de sesión o la sesión abierta se pueden abusar para entrar a cuentas ajenas.',
        'Endurecer el inicio de sesión, los límites de intentos y la duración de la sesión.',
        'el equipo de desarrollo',
        (4, 16),
    ),
    'red.servicios': Explicacion(
        'Hay servicios abiertos a internet que no deberían estarlo (bases de datos, paneles, '
        'accesos remotos).',
        'Cerrar en el firewall todo lo que no sea el servicio público.',
        'quien administra el servidor o el hosting',
        (1, 6),
    ),
    'dns.takeover': Explicacion(
        'Un subdominio tuyo apunta a un servicio que ya no usas; alguien podría reclamarlo y '
        'publicar contenido con tu nombre.',
        'Borrar o corregir los registros DNS que apuntan a servicios abandonados.',
        'quien administra el dominio',
        (1, 3),
    ),
    'correo.transporte': Explicacion(
        'Tu correo puede viajar sin cifrar o ser suplantado; es la puerta de entrada de la '
        'mayoría de los fraudes.',
        'Configurar MTA-STS, TLS-RPT y, si falta, SPF, DKIM y DMARC.',
        'quien administra el dominio o el correo',
        (2, 6),
    ),
    'web.inyeccion': Explicacion(
        'Datos que escribe un visitante llegan sin filtrar a la base de datos o a la página; '
        'eso permite robar información o tomar control.',
        'Usar consultas parametrizadas y escapar la salida en cada punto señalado.',
        'el equipo de desarrollo',
        (6, 24),
    ),
}

PRIORIDAD = {
    'critica': 'Inmediata',
    'alta': 'Esta semana',
    'media': 'Este mes',
    'baja': 'Cuando haya espacio',
}


@dataclass
class Paquete:
    control: str
    nombre: str
    prioridad: str
    severidad: str
    explicacion: Explicacion
    hallazgos: list[Hallazgo] = field(default_factory=list)
    confirmado: bool = False  # al menos un hallazgo verificado a mano

    @property
    def horas(self) -> tuple[int, int]:
        lo, hi = self.explicacion.horas
        extra = max(len(self.hallazgos) - 1, 0)  # cada hallazgo adicional suma algo de trabajo
        return lo + extra, hi + extra * 2


def propuesta(matriz: list[Fila], hallazgos: list[Hallazgo]) -> list[Paquete]:
    """Un paquete por control con algo que corregir: confirmado (falla) o señalado por una
    herramienta con severidad media o mayor. Lo informativo y lo descartado no entra."""
    por_id = {h.id: h for h in hallazgos}
    paquetes = []
    for f in matriz:
        exp = EXPLICACIONES.get(f.control.id)
        if exp is None:
            continue
        hs = [
            por_id[i]
            for i in f.hallazgos
            if i in por_id and por_id[i].estado in ('verificado', 'sin_verificar', 'sospecha')
        ]
        confirmado = any(h.estado == 'verificado' for h in hs)
        relevantes = [
            h for h in hs if h.estado == 'verificado' or h.severidad in ('critica', 'alta', 'media')
        ]
        if not relevantes:
            continue
        sev = min((h.severidad for h in relevantes), key=ORDEN_SEVERIDAD.index)
        paquetes.append(
            Paquete(
                f.control.id,
                f.control.nombre,
                PRIORIDAD.get(sev, 'Cuando haya espacio'),
                sev,
                exp,
                relevantes,
                confirmado,
            )
        )
    paquetes.sort(key=lambda p: (not p.confirmado, ORDEN_SEVERIDAD.index(p.severidad)))
    # Un hallazgo puede tocar varios controles (nuclei cubre exposición y componentes):
    # va solo al primer paquete, para no cobrar dos veces el mismo arreglo.
    usados: set[str] = set()
    unicos = []
    for p in paquetes:
        p.hallazgos = [h for h in p.hallazgos if h.id not in usados]
        if p.hallazgos:
            usados.update(h.id for h in p.hallazgos)
            unicos.append(p)
    return unicos


def veredicto(paquetes: list[Paquete], matriz: list[Fila]) -> str:
    """Una frase que el dueño entienda sin leer nada más."""
    confirmados = [p for p in paquetes if p.confirmado]
    graves = [p for p in confirmados if p.severidad in ('critica', 'alta')]
    sin_verificar = sum(1 for f in matriz if f.estado == 'no_verificado')
    if graves:
        texto = (
            'Encontramos un problema grave que conviene corregir cuanto antes'
            if len(graves) == 1
            else f'Encontramos {len(graves)} problemas graves que conviene corregir cuanto antes'
        ) + ', porque exponen información o el control de tu sitio.'
    elif confirmados:
        texto = 'No encontramos problemas graves, pero sí puntos confirmados que conviene corregir.'
    elif paquetes:
        texto = (
            'No confirmamos problemas graves; las herramientas señalaron puntos que todavía '
            'hay que revisar a mano.'
        )
    else:
        texto = 'En lo que pudimos probar no encontramos problemas que corregir.'
    if sin_verificar == 1:
        texto += (
            ' Quedó un área sin revisar porque no estaba autorizada o no se pudo probar: '
            'eso no significa que esté bien.'
        )
    elif sin_verificar:
        texto += (
            f' Quedaron {sin_verificar} áreas sin revisar porque no estaban autorizadas o no '
            'se pudieron probar: eso no significa que estén bien.'
        )
    return texto
