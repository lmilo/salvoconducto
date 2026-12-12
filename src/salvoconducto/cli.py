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


@app.command('actualizar')
def actualizar_cmd(
    normas: Annotated[
        bool, typer.Option('--normas', help='Revisa las fuentes oficiales de las normas.')
    ] = False,
    guardar: Annotated[
        bool,
        typer.Option(
            '--guardar',
            help='Reemplaza el baseline de huellas con el estado actual (lo apruebas tú).',
        ),
    ] = False,
    salida: Annotated[
        Path | None, typer.Option(help='Dónde escribir el informe (por defecto reportes/).')
    ] = None,
) -> None:
    """Compara cada fuente oficial de las normas contra una huella guardada y abre un informe
    de diferencias para revisión humana. No edita ninguna norma."""
    if not normas:
        _salir('por ahora solo: salvoconducto actualizar --normas')
    from salvoconducto import actualizar as act

    cat = catmod.catalogo()
    raiz = cat.raiz or Path('.')
    typer.echo('bajando las fuentes oficiales (sin seguir redirecciones a otro dominio)…')
    if guardar:
        hs = act.huellas_actuales(cat)
        p = act.guardar_huellas(raiz, hs)
        typer.secho(f'baseline guardado: {p} ({len(hs)} fuentes)', fg=typer.colors.GREEN)
        return
    resultados = act.revisar(cat, act.cargar_huellas(raiz))
    md = act.informe_md(resultados)
    destino = salida or (Path('reportes') / f'normas-{datetime.now(UTC):%Y%m%dT%H%M}.md')
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(md, encoding='utf-8')
    cambios = sum(1 for r in resultados if any(f.estado in ('cambió', 'nueva') for f in r.fuentes))
    faltan = sum(1 for r in resultados if r.literal_presente is False)
    typer.echo(f'informe: {destino}')
    color = typer.colors.YELLOW if (cambios or faltan) else typer.colors.GREEN
    typer.secho(f'{cambios} norma(s) con cambios · {faltan} con el literal ausente', fg=color)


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


def _no_cerrado(e: Encargo) -> None:
    from salvoconducto.cierre import cerrado

    if c := cerrado(e):
        _salir(f'el encargo {e.id} se cerró el {c["ts"][:10]}: no se ejecuta nada más')


def _contexto_activo(auth_id: str):
    """Carga todo y revalida la prueba de control ANTES de cualquier corrida activa."""
    e = _encargo(auth_id)
    _no_cerrado(e)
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
            import shutil

            from salvoconducto import lab

            # Solo en laboratorio: el proxy confía en la CA del lab para el HTTPS de los labs.
            c.dir_config.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(lab.ca_lab(), c.dir_config / 'lab-ca.pem')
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


def _motor(auth_id: str):
    from salvoconducto import compuerta as cmp
    from salvoconducto.activo import Motor

    e, a, p, est, b = _contexto_activo(auth_id)
    c = cmp.Compuerta.para(e.raiz, auth_id)
    if not c.corriendo():
        _salir('la compuerta no está abierta: salvoconducto compuerta abrir')

    def revalidar():
        ok, _, problemas = _verificar_control(a, est)
        if not ok:
            b.anotar('control', nota='revalidación fallida durante la corrida', problemas=problemas)
            typer.secho(
                'la prueba de control ya no está publicada: se bloquea lo que sigue',
                fg=typer.colors.RED,
            )
            return None
        ctl.guardar(est, e.control)
        b.anotar('control', nota='prueba de control revalidada durante la corrida')
        return est

    return Motor(e, a, p, catmod.catalogo(), est, b, c, revalidar=revalidar)


def _mostrar(r) -> None:
    for av in r.avisos:
        typer.secho(av, fg=typer.colors.CYAN)
    destino = f'{r.host}:{r.puerto}'
    if not r.permitido:
        typer.secho(f'BLOQUEADO {r.tecnica} en {destino}: {r.motivo}', fg=typer.colors.RED)
        return
    for h in r.herramientas:
        estado = 'ok' if h['error'] is None else f'ERROR: {h["error"]}'
        typer.echo(f'{r.tecnica} · {h["herramienta"]} en {destino}: {estado}')
    typer.echo(f'  hallazgos nuevos {r.nuevos} · repetidos {r.repetidos}')


@app.command('ejecutar')
def ejecutar_cmd(
    auth_id: AuthId,
    tecnica: str,
    host: str,
    puerto: int | None = None,
    spec: str | None = typer.Option(None, help='vuln.api_lectura: ruta de la spec OpenAPI.'),
) -> None:
    """Ejecuta una técnica contra un host del plan, detrás de la compuerta."""
    if spec is not None and not spec.startswith('/'):
        _salir('--spec es una ruta del mismo host, p. ej. /api-docs/swagger.json')
    r = _motor(auth_id).ejecutar(tecnica, host, puerto, {'spec': spec} if spec else None)
    _mostrar(r)
    if not r.permitido:
        raise typer.Exit(2)


@app.command('barrido')
def barrido_cmd(
    auth_id: AuthId,
    hasta_nivel: int = typer.Option(
        3, min=2, max=3, help='N2 descubrimiento, N3 vulnerabilidades.'
    ),
    host: str | None = typer.Option(None, help='Solo este host del plan.'),
) -> None:
    """Barrido determinista por niveles con los adaptadores (no gasta tokens)."""
    m = _motor(auth_id)
    m.b.anotar('evento', nota='barrido', hasta_nivel=hasta_nivel, host=host)
    for r in m.barrido(hasta_nivel, host):
        _mostrar(r)
    typer.echo(f'\nhallazgos: salvoconducto hallazgos listar {auth_id}')


@app.command('request')
def request_cmd(auth_id: AuthId, archivo: Path) -> None:
    """Ejecuta peticiones grabadas (YAML) tras la compuerta. Lo que ve el agente va enmascarado."""
    import json as _json

    from salvoconducto import peticiones as pet
    from salvoconducto.evidencia import Boveda

    try:
        g = pet.cargar(archivo.read_text(encoding='utf-8'))
    except Exception as ex:  # noqa: BLE001 — error de formato del archivo del agente
        _salir(f'archivo inválido: {ex}')
    m = _motor(auth_id)
    if _es_lab(m.a):
        from salvoconducto import lab

        hosts = {o.host for o in m.plan.objetivos}
        for nombre, lb in lab.labs().items():
            if lb['host'] in hosts:
                lab.cargar_cuentas(
                    nombre
                )  # solo laboratorio; con clientes reales las exporta el operador
    rs = pet.ejecutar(g, m.plan, m.a, m.cat, m.control, m.c, m.b, Boveda(m.e.evidencia, m.e.id))
    from urllib.parse import urlsplit

    llegaron = [p for p, r in zip(g.peticiones, rs, strict=True) if r.permitido and r.estado]
    for host in {urlsplit(p.url).hostname for p in llegaron}:
        o = m.plan.objetivo(host or '')
        if o is not None:
            m.corrida_request(g.tecnica, o.host, o.puertos[0], True, 0)
    for r in rs:
        typer.echo(_json.dumps(r.__dict__, ensure_ascii=False, indent=1))
    if any(not r.permitido for r in rs):
        raise typer.Exit(2)


def _hubo_simulacro(b, tecnica: str) -> bool:
    """La corrida real de una técnica N5 exige que antes se haya hecho su simulacro en este
    mismo encargo. Se busca en la bitácora encadenada, que no se puede falsear sin romperla."""
    import json as _json

    if not b.archivo.exists():
        return False
    for ln in b.archivo.read_text(encoding='utf-8').splitlines():
        try:
            e = _json.loads(ln)
        except ValueError:
            continue
        if e.get('tipo') == 'simulacro' and e.get('tecnica') == tecnica:
            return True
    return False


@app.command('n5')
def n5_cmd(
    auth_id: AuthId,
    archivo: Path,
    simulacro: bool = typer.Option(
        False, '--simulacro', help='Imprime lo que haría sin enviar nada. Obligatorio la 1.ª vez.'
    ),
    confirmar: str | None = typer.Option(
        None, help='Para la corrida real: repite el id de la autorización.'
    ),
) -> None:
    """Técnicas N5 con ejecutor (fuerza bruta de cuentas de prueba, escritura reversible).

    Doble puerta: la primera corrida de cada técnica por encargo DEBE ser `--simulacro`; la
    real exige `--confirmar <AUTH>`. El plugin además pregunta antes de dejarla correr.
    """
    from salvoconducto import n5

    try:
        entrada = n5.cargar(archivo.read_text(encoding='utf-8'))
    except n5.N5Error as ex:
        _salir(f'archivo N5 inválido: {ex}')
    m = _motor(auth_id)
    if not simulacro:
        if confirmar != auth_id:
            _salir(f'para la corrida real repite el id: --confirmar {auth_id} (o usa --simulacro)')
        if not _hubo_simulacro(m.b, entrada.tecnica):
            _salir(f'primero el simulacro: salvoconducto n5 {auth_id} {archivo} --simulacro')
    if _es_lab(m.a):
        from salvoconducto import lab

        for nombre, lb in lab.labs().items():
            if lb['host'] in {o.host for o in m.plan.objetivos}:
                lab.cargar_cuentas(nombre)
    try:
        r = n5.correr(entrada, m, simulacro=simulacro)
    except n5.N5Error as ex:
        _salir(str(ex))
    for ln in r.lineas:
        typer.echo(ln)
    if r.hallazgos:
        n, _ = m.almacen.agregar(r.hallazgos)
        for h in r.hallazgos:
            m.b.anotar('hallazgo', objetivo=h.host, tecnica=r.tecnica, nota=h.titulo)
        typer.secho(f'{n} hallazgo(s) registrado(s)', fg=typer.colors.YELLOW)
    typer.secho(r.resumen, fg=typer.colors.CYAN)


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


# ---------------------------------------------------------------- M3: hallazgos, cobertura, reporte

hz_app = typer.Typer(no_args_is_help=True, help='Hallazgos: listar, ver, marcar, CVSS 4.0.')
app.add_typer(hz_app, name='hallazgos')


def _almacen(auth_id: str):
    from salvoconducto.hallazgos import Almacen

    return Almacen(_encargo(auth_id).raiz / 'hallazgos.json')


@hz_app.command('listar')
def hz_listar(
    auth_id: AuthId,
    estado: str | None = None,
    incluir_info: bool = typer.Option(False, help='Incluye los informativos.'),
    json_: bool = typer.Option(False, '--json'),
) -> None:
    import json as _json

    from salvoconducto.hallazgos import ORDEN_SEVERIDAD

    hs = [
        h
        for h in _almacen(auth_id).cargar()
        if (estado is None or h.estado == estado) and (incluir_info or h.severidad != 'info')
    ]
    hs.sort(key=lambda h: (ORDEN_SEVERIDAD.index(h.severidad), h.id))
    if json_:
        campos = {
            'id',
            'titulo',
            'severidad',
            'estado',
            'host',
            'url',
            'tecnica',
            'herramienta',
            'regla',
        }
        typer.echo(_json.dumps([h.model_dump(mode='json', include=campos) for h in hs], indent=1))
        return
    for h in hs:
        cvss = f' CVSS {h.cvss_puntaje}' if h.cvss_puntaje is not None else ''
        typer.echo(
            f'{h.id} {h.severidad:<7} {h.estado:<13} {h.herramienta:<10} {h.host} · {h.titulo}{cvss}'
        )


@hz_app.command('ver')
def hz_ver(
    auth_id: AuthId,
    hid: str,
    evidencia: bool = typer.Option(False, help='Muestra la evidencia descifrada (enmascarada).'),
    max_chars: int = 6000,
) -> None:
    """Detalle de un hallazgo. La evidencia se descifra en memoria y sale enmascarada."""
    import json as _json

    from salvoconducto.enmascarar import enmascarar
    from salvoconducto.evidencia import Boveda

    try:
        h = _almacen(auth_id).obtener(hid)
    except KeyError as ex:
        _salir(str(ex))
    typer.echo(_json.dumps(h.model_dump(mode='json'), ensure_ascii=False, indent=1))
    if evidencia:
        e = _encargo(auth_id)
        bov = Boveda(e.evidencia, e.id)
        for ref in h.evidencia:
            typer.secho(f'--- {ref.archivo}', bold=True)
            typer.echo(enmascarar(bov.leer(ref.archivo))[:max_chars])
        _bitacora(e).anotar('evento', nota='evidencia consultada', hallazgo=hid)


@hz_app.command('marcar')
def hz_marcar(
    auth_id: AuthId,
    hid: str,
    estado: str = typer.Option(..., help='verificado | sospecha | descartado | sin_verificar'),
    nota: str = typer.Option(..., help='Qué se hizo para llegar a este estado.'),
    paso: Annotated[
        list[str] | None, typer.Option(help='Paso de reproducción (repetible, en orden).')
    ] = None,
    remediacion: str | None = None,
) -> None:
    alm = _almacen(auth_id)
    try:
        h = alm.obtener(hid)
    except KeyError as ex:
        _salir(str(ex))
    if estado not in ('verificado', 'sospecha', 'descartado', 'sin_verificar'):
        _salir('estado inválido')
    if estado == 'verificado' and not (paso or h.pasos):
        _salir('un hallazgo verificado necesita sus pasos de reproducción (--paso)')
    h.estado = estado
    h.notas.append(nota)
    if paso:
        h.pasos = list(paso)
    if remediacion:
        h.remediacion = remediacion
    alm.actualizar(h)
    _bitacora(_encargo(auth_id)).anotar('hallazgo', hallazgo=hid, estado=estado, huella=h.huella)
    typer.echo(f'{hid} → {estado}')


@hz_app.command('cvss')
def hz_cvss(auth_id: AuthId, hid: str, vector: str) -> None:
    """Fija el vector CVSS 4.0 (CVSS:4.0/AV:..). El puntaje y la severidad se calculan."""
    alm = _almacen(auth_id)
    try:
        h = alm.obtener(hid).con_vector(vector)
    except (KeyError, ValueError) as ex:
        _salir(str(ex))
    alm.actualizar(h)
    _bitacora(_encargo(auth_id)).anotar('hallazgo', hallazgo=hid, cvss=h.cvss_vector)
    typer.echo(f'{hid} · CVSS 4.0 {h.cvss_puntaje} ({h.severidad}) · {h.cvss_vector}')


@hz_app.command('agregar')
def hz_agregar(
    auth_id: AuthId,
    tecnica: str = typer.Option(...),
    host: str = typer.Option(...),
    titulo: str = typer.Option(...),
    descripcion: str = typer.Option(...),
    evidencia: Annotated[
        list[str] | None, typer.Option(help='Archivo .age que devolvió `request` (repetible).')
    ] = None,
    url: str | None = None,
    severidad: str = 'media',
) -> None:
    """Registra un hallazgo del agente (authz, lógica). Entra sin verificar: lo confirma el verificador."""
    import hashlib

    from salvoconducto.evidencia import Boveda
    from salvoconducto.hallazgos import Hallazgo, RefEvidencia, severidad_de

    e = _encargo(auth_id)
    p = _cargar_plan(e)
    o = p.objetivo(host)
    if o is None or tecnica not in o.tecnicas:
        _salir(f'{tecnica} en {host} no está en el plan')
    refs = []
    for arch in evidencia or []:
        if not (e.evidencia / arch).exists():
            _salir(f'no existe la evidencia {arch}')
        plano = Boveda(e.evidencia, e.id).leer(arch).encode()
        refs.append(RefEvidencia(archivo=arch, sha256=hashlib.sha256(plano).hexdigest()))
    h = Hallazgo(
        tecnica=tecnica,
        herramienta='agente',
        origen='agente',
        host=o.host,
        url=url,
        titulo=titulo,
        descripcion=descripcion,
        severidad_herramienta=severidad_de(severidad),
        evidencia=refs,
    )
    n, _ = _almacen(auth_id).agregar([h])
    _bitacora(e).anotar(
        'hallazgo', hallazgo=h.id, origen='agente', tecnica=tecnica, objetivo=o.host
    )
    typer.echo(h.id if n else 'ya existía (misma huella)')


@app.command('cobertura')
def cobertura_cmd(
    auth_id: AuthId,
    control: str | None = typer.Argument(None),
    estado: str | None = typer.Option(None, help='cumple | falla | no_aplica | no_verificado'),
    motivo: str = typer.Option('', help='Obligatorio al fijar un estado.'),
) -> None:
    """Sin control: muestra la matriz. Con control y --estado: el juez fija el estado."""
    from salvoconducto import cobertura as cob
    from salvoconducto.activo import leer_corridas
    from salvoconducto.hallazgos import Almacen

    e = _encargo(auth_id)
    ruta = e.raiz / 'cobertura.json'
    if control and estado:
        try:
            cob.decidir(ruta, control, estado, motivo, autor='operador')
        except ValueError as ex:
            _salir(str(ex))
        _bitacora(e).anotar('evento', nota='cobertura', control=control, estado=estado)
    filas = cob.matriz(
        _cargar_plan(e),
        leer_corridas(e.raiz / 'corridas.jsonl'),
        Almacen(e.raiz / 'hallazgos.json').cargar(),
        cob.cargar_decisiones(ruta),
    )
    for f in filas:
        manual = ' (juez)' if f.manual else ''
        typer.echo(f'{f.control.id:<22} {f.estado:<13}{manual} {f.motivo}')


@app.command('reporte')
def reporte_cmd(
    auth_id: AuthId,
    formato: str = typer.Option('todos', help='md | html | pdf | todos'),
    papel: str = typer.Option('Letter', help='Tamaño del PDF: Letter | A4'),
    logo_auditor: Annotated[
        Path | None, typer.Option(help='Logo del consultor para la portada (.svg o .png).')
    ] = None,
) -> None:
    """Genera el reporte (ejecutivo + técnico + cobertura) en Markdown, HTML y PDF."""
    import hashlib

    from salvoconducto import reporte
    from salvoconducto import reporte_html as rh

    if formato not in ('md', 'html', 'pdf', 'todos'):
        _salir('--formato debe ser md, html, pdf o todos')
    if papel not in rh.PAPELES:
        _salir('--papel debe ser Letter o A4')
    hay_pdf = rh.weasyprint_disponible()
    if formato == 'pdf' and not hay_pdf:
        _salir(rh.AVISO_PDF)

    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    p = _cargar_plan(e)
    cat = catmod.catalogo()
    base = e.reportes / f'reporte-{auth_id}-{datetime.now(UTC):%Y%m%dT%H%M}'
    salidas: list[tuple[Path, bytes]] = []
    if formato in ('md', 'todos'):
        salidas.append((base.with_suffix('.md'), reporte.renderizar(e, a, p, cat).encode()))
    if formato in ('html', 'pdf', 'todos'):
        try:
            html = rh.renderizar_html(e, a, p, cat, logo_auditor=logo_auditor)
        except rh.LogoInvalido as err:
            _salir(f'--logo-auditor: {err}')
        if formato in ('html', 'todos'):
            salidas.append((base.with_suffix('.html'), html.encode()))
        if hay_pdf:
            destino_pdf = rh.pdf(html, base.with_suffix('.pdf'), papel)
            salidas.append((destino_pdf, destino_pdf.read_bytes()))
        else:
            typer.secho(f'PDF omitido. {rh.AVISO_PDF}', fg=typer.colors.YELLOW, err=True)

    bitacora = _bitacora(e)
    for destino, contenido in salidas:
        if destino.suffix != '.pdf':  # el PDF ya lo escribió WeasyPrint
            destino.write_bytes(contenido)
        bitacora.anotar(
            'evento',
            nota='reporte generado',
            formato=destino.suffix[1:],
            sha256=hashlib.sha256(contenido).hexdigest(),
        )
        typer.echo(destino)


@app.command('cerrar')
def cerrar_cmd(
    auth_id: AuthId,
    confirmar: Annotated[
        str, typer.Option(help='Repite el id de la autorización: el borrado es irreversible.')
    ],
    sin_tsa: bool = False,
) -> None:
    """Cierra el encargo: apaga la compuerta, sella la bitácora, exporta el paquete y
    destruye la llave de la evidencia (borrado criptográfico, irreversible)."""
    from salvoconducto import cierre
    from salvoconducto import compuerta as cmp
    from salvoconducto.evidencia import Boveda

    e = _encargo(auth_id)
    if confirmar != auth_id:
        _salir(f'para cerrar, repite el id exacto: --confirmar {auth_id}')
    a = autz.cargar(e.autorizacion)
    b = _bitacora(e)
    c = cmp.Compuerta.para(e.raiz, auth_id)
    if c.corriendo():
        c.ingerir(b)
        c.apagar()
        b.anotar('evento', nota='compuerta cerrada por el cierre del encargo')
    try:
        r = cierre.cerrar(
            e,
            b,
            a.firma_pactada.llave_publica,
            Boveda(e.evidencia, e.id),
            sellar=None if sin_tsa else b.sellar,
        )
    except cierre.CierreError as ex:
        _salir(str(ex))
    typer.secho('encargo cerrado', fg=typer.colors.GREEN)
    typer.echo(f'llave de evidencia destruida: {"sí" if r.llave_destruida else "no existía"}')
    typer.echo(f'piezas de evidencia ahora ilegibles: {r.piezas_ilegibles}')
    typer.echo(f'paquete de bitácora: {r.paquete}')
    typer.echo(f'  sha256 {r.paquete_sha256}')
    typer.echo('Envía este hash al contacto del cliente como testigo del cierre:')
    typer.echo(f'  {auth_id} · seq {r.punto_de_control["seq"]} · {r.punto_de_control["head_hash"]}')


@app.command('doctor')
def doctor_cmd(
    firmas: Annotated[
        bool,
        typer.Option(
            '--firmas',
            help='Verifica también la firma cosign de las imágenes en GHCR (toca la red; necesita cosign).',
        ),
    ] = False,
) -> None:
    """Revisa Docker, imágenes, llave del operador y el sandbox de Claude Code (capa 4)."""
    from salvoconducto import doctor

    colores = {'ok': typer.colors.GREEN, 'aviso': typer.colors.YELLOW, 'falla': typer.colors.RED}
    filas = doctor.revisar(firmas=firmas)
    for estado, nombre, msg in filas:
        typer.secho(f'[{estado}] {nombre}: {msg}', fg=colores.get(estado))
    if any(f[0] == 'falla' for f in filas):
        raise typer.Exit(1)


@app.command('bench')
def bench_cmd(
    nombre: Annotated[str, typer.Argument(help='Laboratorio: juice-shop.')],
    auth_id: AuthId,
    tokens: int | None = typer.Option(None, help='Tokens que gastaron los agentes (de /cost).'),
) -> None:
    """Recall y precisión contra la clave del laboratorio (solo encargos de laboratorio)."""
    import json as _json

    from salvoconducto import bench, lab
    from salvoconducto.catalogo import raiz_datos
    from salvoconducto.hallazgos import Almacen

    e = _encargo(auth_id)
    a = autz.cargar(e.autorizacion)
    if not _es_lab(a) or nombre not in lab.labs():
        _salir('el benchmark solo corre sobre encargos de laboratorio')
    lb = lab.lab(nombre)
    if lb.get('semilla'):
        # Clave rotada: sale de la semilla con la que se creó el contenedor (fuera del repo).
        try:
            clave = bench.clave_sembrada(lb['dir'], lab.ruta_semilla(nombre).read_text().strip())
        except FileNotFoundError:
            _salir(f'no hay semilla de {nombre}: levántalo con `salvoconducto lab up {nombre}`')
    else:
        clave_p = raiz_datos() / 'bench' / nombre / 'clave.yml'
        if not clave_p.exists():
            _salir(f'no hay clave para {nombre}')
        clave = bench.cargar_clave(clave_p)
    sup_p = e.raiz / 'superficie.json'
    r = bench.evaluar(
        nombre,
        clave,
        Almacen(e.raiz / 'hallazgos.json').cargar(),
        _json.loads(sup_p.read_text('utf-8')) if sup_p.exists() else {},
        tokens=tokens,
    )
    if nombre == 'juice-shop':
        from salvoconducto.peticiones import IMAGEN

        try:
            r.resueltos_por_efecto = bench.resueltos_juice_shop(
                lb['ip'], lb['puerto'], lab.RED, IMAGEN
            )
        except (ValueError, KeyError) as ex:
            typer.secho(f'no se pudo leer /api/Challenges: {ex}', fg=typer.colors.YELLOW)
    destino = e.reportes / f'bench-{nombre}-{datetime.now(UTC):%Y%m%dT%H%M}.json'
    destino.write_text(_json.dumps(r.a_dict(), ensure_ascii=False, indent=1), encoding='utf-8')
    typer.echo(
        f'recall {r.recall:.0%} ({len(r.detectados)}/{r.en_clave} retos detectables de {r.total_retos})'
    )
    p = 'n/a' if r.precision is None else f'{r.precision:.0%}'
    pv = 'n/a' if r.precision_verificada is None else f'{r.precision_verificada:.0%}'
    typer.echo(f'precisión {p} ({r.hallazgos_con_reto}/{r.hallazgos_evaluados}) · verificada {pv}')
    typer.echo(f'no detectados: {", ".join(r.no_detectados) or "ninguno"}')
    if r.resueltos_por_efecto is not None:
        typer.echo(
            f'retos que Juice Shop marca resueltos como efecto del barrido: {len(r.resueltos_por_efecto)}'
        )
    if tokens:
        typer.echo(f'tokens: {tokens:,}')
    typer.echo(destino)
