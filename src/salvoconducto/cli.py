"""CLI de salvoconducto. Toda acción que toca a un tercero pasa por el guardián; todo lo
que se decide queda en la bitácora del encargo."""

from __future__ import annotations

import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from salvoconducto import autorizacion as autz
from salvoconducto import bitacora as bit
from salvoconducto import catalogo as catmod
from salvoconducto import control as ctl
from salvoconducto import guardian, llaves
from salvoconducto.encargo import Encargo
from salvoconducto.models import DocumentoFirmado

app = typer.Typer(
    no_args_is_help=True,
    help='Auditoría de terceros solo con autorización firmada y prueba de control.',
)
llave_app = typer.Typer(no_args_is_help=True, help='Llave Ed25519 del operador.')
aut_app = typer.Typer(
    no_args_is_help=True, help='Autorización: crear, validar, documento, firmada.'
)
ctl_app = typer.Typer(
    no_args_is_help=True, help='Prueba técnica de control (DNS TXT o /.well-known/).'
)
bit_app = typer.Typer(no_args_is_help=True, help='Bitácora encadenada.')
cat_app = typer.Typer(no_args_is_help=True, help='Catálogo de técnicas, proveedores y normas.')
app.add_typer(llave_app, name='llave')
app.add_typer(aut_app, name='autorizacion')
app.add_typer(ctl_app, name='control')
app.add_typer(bit_app, name='bitacora')
app.add_typer(cat_app, name='catalogo')

AuthId = Annotated[str, typer.Argument(help='ID de la autorización (AUT-AAAAMMDD-xxxxxx).')]


def _salir(msg: str, codigo: int = 1) -> None:
    typer.secho(msg, fg=typer.colors.RED, err=True)
    raise typer.Exit(codigo)


def _encargo(auth_id: str) -> Encargo:
    e = Encargo.de(auth_id)
    if not e.autorizacion.exists():
        _salir(f'no existe el encargo {auth_id} en {e.raiz}')
    return e


def _bitacora(e: Encargo) -> bit.Bitacora:
    try:
        k = llaves.privada()
    except FileNotFoundError:
        k = None
    return bit.Bitacora(e.bitacora, e.id, k)


# ---------------------------------------------------------------- llave


@llave_app.command('nueva')
def llave_nueva(sobrescribir: bool = False) -> None:
    """Crea la llave del operador (una por persona, no por encargo)."""
    try:
        ruta = llaves.crear(sobrescribir=sobrescribir)
    except FileExistsError as e:
        _salir(str(e))
    typer.echo(f'llave creada en {ruta} (permisos 600)')
    typer.echo(f'pública: {llaves.publica_b64(llaves.privada())}')


@llave_app.command('publica')
def llave_publica() -> None:
    typer.echo(llaves.publica_b64(llaves.privada()))


# ---------------------------------------------------------------- autorización


@aut_app.command('nueva')
def aut_nueva(idioma: str = typer.Option('es', help='es | en')) -> None:
    """Crea el encargo y el borrador de autorizacion.yml para completar."""
    try:
        pub = llaves.publica_b64(llaves.privada())
    except FileNotFoundError:
        _salir('primero crea tu llave: salvoconducto llave nueva')
    auth_id = autz.nuevo_id()
    e = Encargo.de(auth_id)
    e.crear()
    e.autorizacion.write_text(autz.esqueleto(auth_id, pub, idioma), encoding='utf-8')
    _bitacora(e).anotar('evento', nota='encargo creado')
    typer.echo(f'{auth_id}\nborrador: {e.autorizacion}')


@aut_app.command('validar')
def aut_validar(
    auth_id: AuthId,
    borrador: bool = typer.Option(False, help='Omite lo que solo existe tras firmar.'),
) -> None:
    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    ps = autz.validar(a, catmod.catalogo(), dir_encargo=e.raiz, borrador=borrador)
    for p in ps:
        color = typer.colors.RED if p.gravedad == 'error' else typer.colors.YELLOW
        typer.secho(f'[{p.gravedad}] {p.campo}: {p.mensaje}', fg=color)
    if autz.errores(ps):
        raise typer.Exit(1)
    typer.secho(f'válida · hash {autz.hash_canonico(a)}', fg=typer.colors.GREEN)


@aut_app.command('documento')
def aut_documento(auth_id: AuthId) -> None:
    """Genera el documento para firmar (Markdown) y el anexo de transmisión de datos."""
    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    cat = catmod.catalogo()
    ps = autz.errores(autz.validar(a, cat, dir_encargo=e.raiz, borrador=True))
    if ps:
        _salir('la autorización tiene errores: corre `autorizacion validar --borrador`')
    for plantilla in ('autorizacion', 'contrato-transmision'):
        destino = e.raiz / f'{plantilla}.{a.idioma}.md'
        destino.write_text(autz.renderizar(a, cat, plantilla), encoding='utf-8')
        typer.echo(destino)
    _bitacora(e).anotar('evento', nota='documento generado', auth_hash=autz.hash_canonico(a))


@aut_app.command('firmada')
def aut_firmada(
    auth_id: AuthId,
    archivo: Path,
    tipo: str = typer.Option(..., help='digital | manuscrita'),
    declaracion: str = typer.Option('', help='Firma manuscrita: cómo constataste quién firmó.'),
) -> None:
    """Registra el documento firmado por el cliente (copia + sha256)."""
    e = _encargo(auth_id)
    if tipo not in ('digital', 'manuscrita'):
        _salir('tipo debe ser digital o manuscrita')
    if tipo == 'manuscrita' and len(declaracion) < 20:
        _salir(
            'firma manuscrita: describe en --declaracion cómo constataste la identidad y la facultad del firmante'
        )
    a = autz.cargar(e.autorizacion)
    destino = e.raiz / f'autorizacion.firmada{archivo.suffix}'
    shutil.copy2(archivo, destino)
    a.documento_firmado = DocumentoFirmado(
        archivo=destino.name,
        sha256=autz.sha256_archivo(destino),
        tipo_firma=tipo,
        verificacion=declaracion or 'firma digital: pendiente de verificar con pyHanko',
    )
    autz.guardar(a, e.autorizacion)
    _bitacora(e).anotar(
        'evento',
        nota='documento firmado registrado',
        sha256=a.documento_firmado.sha256,
        tipo_firma=tipo,
    )
    typer.echo(f'registrado {destino.name} · sha256 {a.documento_firmado.sha256}')


# ---------------------------------------------------------------- control


@ctl_app.command('token')
def ctl_token(auth_id: AuthId) -> None:
    """Emite (o reemite si cambió la autorización) el token que publica el cliente."""
    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    est = ctl.cargar(e.control)
    if est is None or est.hash != autz.hash_canonico(a):
        est = ctl.nuevo_estado(a)
        ctl.guardar(est, e.control)
        _bitacora(e).anotar('control', nota='token emitido', auth_hash=est.hash)
    for linea in ctl.instrucciones(a, est):
        typer.echo(linea)


@ctl_app.command('verificar')
def ctl_verificar(auth_id: AuthId) -> None:
    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    est = ctl.cargar(e.control)
    if est is None:
        _salir('primero emite el token: salvoconducto control token')
    ok, cubiertos, problemas = _verificar_control(a, est)
    b = _bitacora(e)
    if not ok:
        b.anotar('control', nota='prueba de control fallida', problemas=problemas)
        _salir('\n'.join(problemas))
    ctl.guardar(est, e.control)
    b.anotar('control', nota='prueba de control verificada', cubiertos=cubiertos)
    for h, m in cubiertos.items():
        typer.echo(f'{h}: {m}')


def _es_lab(a) -> bool:
    return all(x.entorno == 'laboratorio' for x in a.alcance.incluidos)


def _verificar_control(a, est):
    if _es_lab(a):
        from salvoconducto import lab

        return ctl.verificar(a, est, txt=lab.txt, web=lambda h: None)
    return ctl.verificar(a, est)


# ---------------------------------------------------------------- plan y decisión


@app.command('plan')
def plan_cmd(auth_id: AuthId) -> None:
    """Arma y firma el plan de ejecución: lo único que el motor activo puede hacer."""
    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    cat = catmod.catalogo()
    errs = autz.errores(autz.validar(a, cat, dir_encargo=e.raiz))
    if errs:
        _salir('autorización inválida:\n' + '\n'.join(f'- {p.campo}: {p.mensaje}' for p in errs))
    est = ctl.cargar(e.control)
    if est is None or est.verificado_en is None or est.hash != autz.hash_canonico(a):
        _salir('falta la prueba de control verificada para esta versión de la autorización')
    laboratorio = None
    if any(x.entorno == 'laboratorio' for x in a.alcance.incluidos):
        from salvoconducto import lab

        laboratorio = lab.verificados()
    p = guardian.firmar_plan(
        guardian.construir_plan(a, cat, laboratorio=laboratorio), llaves.privada()
    )
    e.plan.write_text(p.model_dump_json(indent=2), encoding='utf-8')
    _bitacora(e).anotar('evento', nota='plan firmado', plan_sha256=autz.sha256_archivo(e.plan))
    for o in p.objetivos:
        provs = ', '.join(o.proveedores) or 'sin proveedor detectado'
        typer.secho(
            f'{o.host} → {o.ips} · {provs}{" · IP compartida" if o.compartida else ""}', bold=True
        )
        typer.echo(f'  técnicas: {", ".join(o.tecnicas) or "ninguna"}')
        for t, m in o.excluidas.items():
            typer.secho(f'  excluida {t}: {m}', fg=typer.colors.YELLOW)
    for h, m in p.hosts_excluidos.items():
        typer.secho(f'{h} FUERA: {m}', fg=typer.colors.RED)


def _cargar_plan(e: Encargo) -> guardian.Plan:
    if not e.plan.exists():
        _salir('no hay plan: corre `salvoconducto plan`')
    return guardian.Plan.model_validate_json(e.plan.read_text(encoding='utf-8'))


@app.command('decidir')
def decidir_cmd(
    auth_id: AuthId,
    host: str,
    tecnica: str,
    ip: str | None = None,
    puerto: int | None = None,
    ruta: str | None = None,
) -> None:
    """Pregunta al guardián si una acción está permitida ahora (y lo anota)."""
    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    d = guardian.decidir(
        _cargar_plan(e),
        a,
        catmod.catalogo(),
        ctl.cargar(e.control),
        host,
        tecnica,
        ip=ip,
        puerto=puerto,
        ruta=ruta,
    )
    _bitacora(e).anotar(
        'evento' if d.permitido else 'bloqueo',
        objetivo=host,
        tecnica=tecnica,
        nota='consulta al guardián',
        motivo_bloqueo=None if d.permitido else d.motivo,
    )
    for av in d.avisos_legales:
        typer.secho(av, fg=typer.colors.CYAN)
    if not d.permitido:
        _salir(f'BLOQUEADO: {d.motivo}', 2)
    typer.secho(f'PERMITIDO: {d.motivo}', fg=typer.colors.GREEN)


# ---------------------------------------------------------------- bitácora


@bit_app.command('verificar')
def bit_verificar(auth_id: AuthId) -> None:
    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    probs = bit.verificar(e.bitacora, a.firma_pactada.llave_publica)
    if probs:
        _salir('NO ÍNTEGRA:\n' + '\n'.join(probs))
    typer.secho('íntegra', fg=typer.colors.GREEN)


@bit_app.command('sellar')
def bit_sellar(auth_id: AuthId, motivo: str = 'cierre de sesión', sin_tsa: bool = False) -> None:
    """Punto de control firmado + sello RFC 3161 en dos TSA."""
    e = _encargo(auth_id)
    b = _bitacora(e)
    cp = b.punto_de_control(motivo)
    typer.echo(f'punto de control seq={cp["seq"]} head={cp["head_hash"]}')
    if not sin_tsa:
        for p in b.sellar(cp):
            typer.echo(f'sello: {p.name}')
    typer.echo('Envía este hash al contacto del cliente como testigo:')
    typer.echo(f'  {auth_id} · seq {cp["seq"]} · {cp["head_hash"]}')


@bit_app.command('exportar')
def bit_exportar(auth_id: AuthId, destino: Path | None = None) -> None:
    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    destino = destino or e.reportes / f'bitacora-{auth_id}-{datetime.now(UTC):%Y%m%dT%H%M}.zip'
    bit.exportar(e.bitacora, destino, a.firma_pactada.llave_publica)
    typer.echo(destino)


# ---------------------------------------------------------------- catálogo


@cat_app.command('tecnicas')
def cat_tecnicas() -> None:
    for t in sorted(catmod.catalogo().tecnicas.values(), key=lambda t: (t.nivel, t.id)):
        typer.echo(
            f'N{t.nivel} {t.estado_defecto} {t.riesgo:<9} {t.id:<34} {t.nombre.get("es", "")}'
        )


@cat_app.command('proveedores')
def cat_proveedores() -> None:
    for p in catmod.catalogo().proveedores.values():
        typer.echo(
            f'{p.id:<22} {p.pruebas_activas:<15} {p.estado_verificacion:<11} {p.url_politica or "-"}'
        )


@cat_app.command('revisar')
def cat_revisar() -> None:
    """Falla si alguna norma o política superó su plazo de revisión (lo corre el CI)."""
    vencidos = catmod.catalogo().vencidos(datetime.now(UTC).date())
    if vencidos:
        _salir('revisar:\n' + '\n'.join(vencidos))
    typer.echo('catálogo al día')


if __name__ == '__main__':
    app()


# ---------------------------------------------------------------- M1: pasivo y contacto

cto_app = typer.Typer(no_args_is_help=True, help='Primer contacto y aviso gratuito (con linter).')
app.add_typer(cto_app, name='contacto')


def _dir_prospecto(dominio: str) -> Path:
    from salvoconducto.encargo import dir_encargos

    return dir_encargos().parent / 'prospectos' / dominio


@app.command('pasivo')
def pasivo_cmd(
    dominio: str,
    rapido: bool = typer.Option(False, help='Omite CT y Wayback (lentos).'),
) -> None:
    """Reconocimiento pasivo con la lista cerrada de fuentes (antes de cualquier firma)."""
    import os

    from salvoconducto import pasivo
    from salvoconducto.red import dominio_registrable, normalizar_host

    d = dominio_registrable(normalizar_host(dominio))
    carpeta = _dir_prospecto(d) / datetime.now(UTC).strftime('%Y%m%dT%H%M%S')
    carpeta.mkdir(parents=True, exist_ok=True)
    try:
        k = llaves.privada()
    except FileNotFoundError:
        k = None
    b = bit.Bitacora(carpeta / 'bitacora', f'PROSPECTO-{d}', k)
    b.anotar('evento', nota='reconocimiento pasivo: lista cerrada de fuentes', objetivo=d)
    claves = {
        n: os.environ[v]
        for n, v in (
            ('shodan', 'SHODAN_API_KEY'),
            ('webrisk', 'WEBRISK_API_KEY'),
            ('certspotter', 'CERTSPOTTER_API_KEY'),
        )
        if os.environ.get(v)
    }
    p = pasivo.Motor(d, catmod.catalogo(), bitacora=b, claves=claves).correr(
        terceros_lentos=not rapido
    )
    pasivo.guardar(p, carpeta / 'pasivo.json')
    if k:
        b.punto_de_control('fin del reconocimiento pasivo')
    sev = {'critica': typer.colors.RED, 'alta': typer.colors.RED, 'media': typer.colors.YELLOW}
    for o in sorted(
        p.observaciones,
        key=lambda o: ['critica', 'alta', 'media', 'baja', 'info'].index(o.severidad),
    ):
        marca = ' [AVISO GRATUITO]' if o.aviso_gratuito else ''
        typer.secho(f'{o.severidad:<7} {o.titulo} · {o.fuente}{marca}', fg=sev.get(o.severidad))
    for f, e in p.errores.items():
        typer.secho(f'fuente {f} no respondió: {e}', fg=typer.colors.BRIGHT_BLACK)
    typer.echo(f'\n{carpeta / "pasivo.json"}')


def _ultimo_prospecto(dominio: str) -> Path:
    base = _dir_prospecto(dominio)
    corridas = sorted(base.glob('*/pasivo.json')) if base.exists() else []
    if not corridas:
        _salir(f'no hay reconocimiento pasivo de {dominio}: corre `salvoconducto pasivo {dominio}`')
    return corridas[-1]


@cto_app.command('borrador')
def cto_borrador(
    dominio: str,
    tipo: str = typer.Option('contacto', help='contacto | aviso'),
    idioma: str = typer.Option('es', help='es | en'),
    negocio: str = typer.Option(..., help='Nombre del negocio destinatario.'),
    remitente: str = typer.Option(..., help='Tu nombre o el de tu empresa.'),
    canal: str = typer.Option(
        'el contacto publicado en su sitio',
        help='Por dónde se envía (security.txt, correo oficial…).',
    ),
) -> None:
    """Redacta el primer contacto o el aviso gratuito desde las observaciones pasivas."""
    import json

    from salvoconducto import contacto

    f = _ultimo_prospecto(dominio)
    obs = json.loads(f.read_text(encoding='utf-8'))['observaciones']
    if tipo == 'aviso':
        obs = [o for o in obs if o['aviso_gratuito']]
        if not obs:
            _salir('no hay observaciones que ameriten aviso gratuito')
    else:
        obs = [o for o in obs if o['severidad'] != 'info'][:6]
    plantilla = 'aviso-gratuito' if tipo == 'aviso' else 'primer-contacto'
    texto = contacto.renderizar(
        plantilla,
        idioma,
        negocio=negocio,
        remitente=remitente,
        canal=canal,
        observaciones=[{'que': o['titulo'], 'fuente': o['fuente']} for o in obs],
    )
    destino = f.parent / f'{plantilla}.{idioma}.md'
    destino.write_text(texto, encoding='utf-8')
    faltas = contacto.revisar(texto, tipo)
    typer.echo(texto)
    typer.echo(f'\n{destino}')
    if faltas:
        _salir(
            'el linter bloquea este texto:\n'
            + '\n'.join(f'- {x.regla}: {x.fragmento}' for x in faltas)
        )
    typer.secho(
        'el linter no encontró problemas. Envíalo tú, a mano; la herramienta nunca envía.',
        fg=typer.colors.GREEN,
    )


@cto_app.command('revisar')
def cto_revisar(
    archivo: Path, tipo: str = typer.Option('contacto', help='contacto | aviso')
) -> None:
    """Pasa el linter sobre un texto que editaste a mano."""
    from salvoconducto import contacto

    faltas = contacto.revisar(archivo.read_text(encoding='utf-8'), tipo)
    if faltas:
        _salir('\n'.join(f'- {x.regla}: {x.fragmento}' for x in faltas))
    typer.secho('sin problemas', fg=typer.colors.GREEN)


# ---------------------------------------------------------------- M2: laboratorio, compuerta, ejecutar

lab_app = typer.Typer(no_args_is_help=True, help='Laboratorios locales (Juice Shop…) en TEST-NET.')
cmp_app = typer.Typer(no_args_is_help=True, help='Compuerta de red: abrir, cerrar, estado.')
app.add_typer(lab_app, name='lab')
app.add_typer(cmp_app, name='compuerta')


@lab_app.command('up')
def lab_up(nombre: str = typer.Argument('juice-shop')) -> None:
    from salvoconducto import lab

    x = lab.arriba(nombre)
    typer.echo(f'{nombre} en {x["host"]} ({x["ip"]}:{x["puerto"]}) · red {lab.RED}')


@lab_app.command('down')
def lab_down(nombre: str = typer.Argument('juice-shop')) -> None:
    from salvoconducto import lab

    lab.abajo(nombre)


@lab_app.command('token')
def lab_token(auth_id: AuthId) -> None:
    """Hace de cliente del laboratorio: publica el token de control en el DNS del lab."""
    from salvoconducto import lab

    e = _encargo(auth_id)
    est = ctl.cargar(e.control)
    if est is None:
        _salir('primero emite el token: salvoconducto control token')
    lab.publicar_token(ctl.token(est))
    typer.echo('token publicado en el DNS del laboratorio')


def _contexto_activo(auth_id: str):
    """Carga todo y revalida la prueba de control ANTES de cualquier corrida activa."""
    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    p = _cargar_plan(e)
    if not guardian.plan_integro(p):
        _salir('el plan no está firmado o fue alterado')
    est = ctl.cargar(e.control)
    if est is None:
        _salir('falta la prueba de control')
    ok, _, problemas = _verificar_control(a, est)
    b = _bitacora(e)
    if not ok:
        b.anotar('control', nota='revalidación fallida antes de la corrida', problemas=problemas)
        _salir(
            'la prueba de control ya no está publicada: no se ejecuta nada.\n'
            + '\n'.join(problemas)
        )
    ctl.guardar(est, e.control)
    b.anotar('control', nota='prueba de control revalidada antes de la corrida')
    return e, a, p, est, b


@cmp_app.command('abrir')
def cmp_abrir(auth_id: AuthId) -> None:
    """Levanta la compuerta con el plan firmado (y la cierra el kernel al vencer la franja)."""
    from salvoconducto import compuerta as cmp

    e, a, p, _est, b = _contexto_activo(auth_id)
    c = cmp.Compuerta.para(e.raiz, auth_id)
    if c.corriendo():
        c.aplicar(p)
    else:
        if _es_lab(a):
            from salvoconducto import lab

            c.levantar(p, red_docker=lab.RED, ip=lab.IP_COMPUERTA)
        else:
            c.levantar(p)
    fin = cmp.fin_de_franja(p, datetime.now(UTC))
    b.anotar('evento', nota='compuerta abierta', hasta=fin.isoformat() if fin else None)
    typer.echo(
        f'compuerta {c.nombre} abierta hasta {fin}'
        if fin
        else 'fuera de la ventana: compuerta cerrada'
    )


@cmp_app.command('cerrar')
def cmp_cerrar(auth_id: AuthId, apagar: bool = True) -> None:
    """Interruptor: corta toda la salida en el acto (procedimiento de parada del cliente)."""
    from salvoconducto import compuerta as cmp

    e = _encargo(auth_id)
    c = cmp.Compuerta.para(e.raiz, auth_id)
    b = _bitacora(e)
    if c.corriendo():
        c.ingerir(b)
    c.apagar() if apagar else c.cerrar()
    b.anotar('evento', nota='compuerta cerrada')
    typer.echo('compuerta cerrada')


@app.command('ejecutar')
def ejecutar_cmd(auth_id: AuthId, tecnica: str, host: str, puerto: int | None = None) -> None:
    """Ejecuta una técnica contra un host del plan, detrás de la compuerta."""
    import hashlib

    from salvoconducto import compuerta as cmp
    from salvoconducto.adaptadores import ADAPTADORES, esquema_de

    e, a, p, est, b = _contexto_activo(auth_id)
    o = p.objetivo(host)
    puerto = puerto or (o.puertos[0] if o else 443)
    d = guardian.decidir(p, a, catmod.catalogo(), est, host, tecnica, puerto=puerto, ruta='/')
    if not d.permitido:
        b.anotar('bloqueo', objetivo=host, tecnica=tecnica, motivo_bloqueo=d.motivo)
        _salir(f'BLOQUEADO: {d.motivo}', 2)
    for av in d.avisos_legales:
        typer.secho(av, fg=typer.colors.CYAN)
    adaptadores = ADAPTADORES.get(tecnica)
    if not adaptadores:
        _salir(f'todavía no hay herramienta para {tecnica}')
    c = cmp.Compuerta.para(e.raiz, auth_id)
    if not c.corriendo():
        _salir('la compuerta no está abierta: salvoconducto compuerta abrir')
    c.aplicar(p)
    for ad in adaptadores:
        argv = ad.argv(d.host, puerto, esquema_de(puerto), p.ritmo_max_rps)
        r = cmp.ejecutar(c, ad.imagen, argv, directo=ad.directo)
        resultados = ad.parsear(r.stdout)
        destino = e.evidencia / f'{datetime.now(UTC):%Y%m%dT%H%M%S}-{ad.herramienta}.jsonl'
        destino.write_text(r.stdout, encoding='utf-8')
        b.anotar(
            'accion',
            objetivo=d.host,
            ip=d.ip,
            tecnica=tecnica,
            herramienta=ad.herramienta,
            imagen=ad.imagen,
            argv=argv,
            salida=r.returncode,
            resultado=hashlib.sha256(r.stdout.encode()).hexdigest(),
            resultados=len(resultados),
        )
        typer.echo(f'{ad.herramienta}: {len(resultados)} resultados · {destino}')
    n = c.ingerir(b)
    typer.echo(f'{n} eventos de la compuerta pasados a la bitácora')


@lab_app.command('autorizacion')
def lab_autorizacion(nombre: str = typer.Argument('juice-shop')) -> None:
    """Crea un encargo desde la autorización de ejemplo del laboratorio (fechas y llave actuales)."""
    from datetime import timedelta

    import yaml

    from salvoconducto.catalogo import raiz_datos

    ejemplo = raiz_datos() / 'bench' / nombre / 'autorizacion.ejemplo.yml'
    data = yaml.safe_load(ejemplo.read_text(encoding='utf-8'))
    hoy = datetime.now(UTC)
    data['id'] = autz.nuevo_id()
    data['firma_pactada']['llave_publica'] = llaves.publica_b64(llaves.privada())
    data['firmante']['certificado']['fecha_expedicion'] = hoy.date().isoformat()
    data['calendario']['desde'] = (hoy - timedelta(minutes=5)).isoformat(timespec='seconds')
    data['calendario']['hasta'] = (hoy + timedelta(days=7)).isoformat(timespec='seconds')
    e = Encargo.de(data['id'])
    e.crear()
    e.autorizacion.write_text(
        yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding='utf-8'
    )
    _bitacora(e).anotar('evento', nota=f'encargo de laboratorio {nombre}')
    typer.echo(data['id'])
