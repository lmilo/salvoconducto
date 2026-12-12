"""Controlador de la compuerta de red (capa 2). La CLI es la dueña del cortafuegos: lo
llena desde el plan firmado, lo vacía al cerrar y pasa los logs a la bitácora.

Las herramientas corren en contenedores que comparten la red de la compuerta
(`--network container:<compuerta>`), sin capacidades y con UID fijo:
- UID 2000: solo HTTP, a través del proxy (no tiene ninguna regla de salida directa).
- UID 3000: TCP directo, solo hacia IP:puerto de hosts NO compartidos y con técnicas
  que lo necesitan (puertos, TLS).
"""

from __future__ import annotations

import json
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from salvoconducto.bitacora import Bitacora
from salvoconducto.enmascarar import enmascarar_obj
from salvoconducto.guardian import Plan, en_ventana

IMAGEN = 'salvoconducto/compuerta:0.1.0'
UID_HTTP = 2000
UID_DIRECTO = 3000
PROXY = 'http://127.0.0.1:8080'
# Técnicas que necesitan TCP directo (no pasan por un proxy HTTP).
TECNICAS_DIRECTAS = {'descubrimiento.puertos', 'tls.escaneo', 'correo.mx_tls'}
# Métodos de escritura que habilita cada técnica en el proxy.
METODOS_POR_TECNICA = {
    'auth.credenciales': ['POST'],
    'auth.fuerza_bruta': ['POST'],
    'authz.idor': ['POST'],
    'vuln.dast_activo': ['POST'],
    'explotacion.acceso': ['POST'],
    'explotacion.escritura': ['POST', 'PUT', 'PATCH', 'DELETE'],
}


def _docker(
    *args: str, check: bool = True, entrada: str | None = None
) -> subprocess.CompletedProcess:
    return subprocess.run(
        ['docker', *args], capture_output=True, text=True, check=check, input=entrada
    )


def fin_de_franja(plan: Plan, ahora: datetime) -> datetime | None:
    """Hasta cuándo puede estar abierta la compuerta desde `ahora`: el menor entre el fin
    de la autorización y el fin de la franja horaria en curso. None = cerrada."""
    if en_ventana(plan, ahora) is not None:
        return None
    fin = plan.hasta
    if plan.horario:
        local = ahora.astimezone(ZoneInfo(plan.zona_horaria))
        dia = ['lun', 'mar', 'mie', 'jue', 'vie', 'sab', 'dom'][local.weekday()]
        for f in plan.horario:
            if dia in f.dias and f.desde <= local.time() < f.hasta:
                cierre = local.replace(
                    hour=f.hasta.hour, minute=f.hasta.minute, second=f.hasta.second, microsecond=0
                )
                fin = min(fin, cierre.astimezone(UTC))
    return fin


def config(plan: Plan, ahora: datetime) -> dict:
    fin = fin_de_franja(plan, ahora)
    hosts = {}
    for o in plan.objetivos:
        if not [t for t in o.tecnicas if not t.startswith('pasivo.')]:
            continue
        metodos = sorted({m for t in o.tecnicas for m in METODOS_POR_TECNICA.get(t, [])})
        hosts[o.host] = {
            'ips': o.ips,
            'puertos': o.puertos,
            'rutas': o.rutas,
            'metodos': metodos,
            'compartida': o.compartida,
        }
    return {
        'auth_id': plan.auth_id,
        'abierta': fin is not None,
        'hasta_epoch': fin.timestamp() if fin else 0,
        'rps': plan.ritmo_max_rps,
        'hosts': hosts,
        'exclusiones_ruta': plan.exclusiones_ruta,
    }


def sets_nft(plan: Plan, ahora: datetime) -> str:
    """Comandos nft que cargan los sets con timeout hasta el fin de la franja."""
    fin = fin_de_franja(plan, ahora)
    lineas = [
        'flush set inet salvo alcance4',
        'flush set inet salvo alcance6',
        'flush set inet salvo directo4',
        'flush set inet salvo directo6',
    ]
    if fin is None:
        return '\n'.join(lineas) + '\n'
    seg = max(1, int((fin - ahora).total_seconds()))
    for o in plan.objetivos:
        activas = [t for t in o.tecnicas if not t.startswith('pasivo.')]
        if not activas:
            continue
        directo = not o.compartida and bool(TECNICAS_DIRECTAS & set(activas))
        for ip in o.ips:
            fam = '6' if ':' in ip else '4'
            for p in o.puertos:
                lineas.append(
                    f'add element inet salvo alcance{fam} {{ {ip} . {p} timeout {seg}s }}'
                )
                if directo:
                    lineas.append(
                        f'add element inet salvo directo{fam} {{ {ip} . {p} timeout {seg}s }}'
                    )
    return '\n'.join(lineas) + '\n'


@dataclass
class Compuerta:
    nombre: str
    dir_config: Path  # se monta en /etc/salvo (solo lectura)
    dir_logs: Path  # se monta en /var/log/salvo

    @classmethod
    def para(cls, raiz_encargo: Path, auth_id: str) -> Compuerta:
        return cls(
            f'salvo-compuerta-{auth_id.lower()}',
            raiz_encargo / 'compuerta',
            raiz_encargo / 'compuerta' / 'logs',
        )

    @property
    def resolv(self) -> Path:
        """resolv.conf propio: solo el resolvedor de la compuerta (nunca el DNS de Docker)."""
        return self.dir_config / 'resolv.conf'

    def corriendo(self) -> bool:
        r = _docker('inspect', '-f', '{{.State.Running}}', self.nombre, check=False)
        return r.returncode == 0 and r.stdout.strip() == 'true'

    def levantar(
        self,
        plan: Plan,
        red_docker: str = 'bridge',
        ip: str | None = None,
        ahora: datetime | None = None,
    ) -> None:
        ahora = ahora or datetime.now(UTC)
        self.dir_config.mkdir(parents=True, exist_ok=True)
        self.dir_logs.mkdir(parents=True, exist_ok=True)
        self.dir_logs.chmod(0o777)  # los UID sin privilegios del contenedor escriben aquí
        self._escribir(plan, ahora)
        args = [
            'run',
            '-d',
            '--name',
            self.nombre,
            '--label',
            'salvoconducto.compuerta=1',
            '--cap-drop',
            'ALL',
            '--cap-add',
            'NET_ADMIN',
            '--cap-add',
            'SETUID',
            '--cap-add',
            'SETGID',
            '--security-opt',
            'no-new-privileges',
            '--sysctl',
            'net.ipv4.ip_unprivileged_port_start=0',
            '--dns',
            '127.0.0.1',
            '--network',
            red_docker,
        ]
        if ip:
            args += ['--ip', ip]
        args += [
            '-v',
            f'{self.dir_config}:/etc/salvo:ro',
            '-v',
            f'{self.dir_logs}:/var/log/salvo',
            '-v',
            f'{self.resolv}:/etc/resolv.conf:ro',
            IMAGEN,
        ]
        _docker(*args)
        for _ in range(100):
            if (self.dir_logs / 'estado').exists():
                return
            if not self.corriendo():
                break
            time.sleep(0.2)
        logs = _docker('logs', self.nombre, check=False)
        raise RuntimeError(f'la compuerta no arrancó: {logs.stderr[-500:]}')

    def _escribir(self, plan: Plan, ahora: datetime) -> None:
        self.resolv.write_text(
            'nameserver 127.0.0.1\noptions ndots:0 attempts:1 timeout:2\n', encoding='utf-8'
        )
        (self.dir_config / 'compuerta.json').write_text(
            json.dumps(config(plan, ahora), indent=1), encoding='utf-8'
        )
        (self.dir_config / 'sets.nft').write_text(sets_nft(plan, ahora), encoding='utf-8')

    def aplicar(self, plan: Plan, ahora: datetime | None = None) -> None:
        """Recarga el plan (al entrar a una franja o tras revalidar el control)."""
        ahora = ahora or datetime.now(UTC)
        self._escribir(plan, ahora)
        _docker('exec', self.nombre, 'nft', '-f', '/etc/salvo/sets.nft')

    def cerrar(self) -> None:
        """Interruptor: vacía los sets y marca la compuerta cerrada. El kernel corta en el acto."""
        cfg_path = self.dir_config / 'compuerta.json'
        if cfg_path.exists():
            cfg = json.loads(cfg_path.read_text(encoding='utf-8'))
            cfg['abierta'] = False
            cfg_path.write_text(json.dumps(cfg, indent=1), encoding='utf-8')
        if self.corriendo():
            for s in ('alcance4', 'alcance6', 'directo4', 'directo6'):
                _docker('exec', self.nombre, 'nft', 'flush', 'set', 'inet', 'salvo', s, check=False)

    def apagar(self) -> None:
        self.cerrar()
        _docker('stop', '-t', '2', self.nombre, check=False)
        _docker('rm', '-f', self.nombre, check=False)

    def bloqueados_kernel(self) -> int:
        r = _docker(
            'exec',
            self.nombre,
            'nft',
            '-j',
            'list',
            'counter',
            'inet',
            'salvo',
            'bloqueados',
            check=False,
        )
        try:
            for x in json.loads(r.stdout)['nftables']:
                if 'counter' in x:
                    return int(x['counter']['packets'])
        except (ValueError, KeyError):
            pass
        return -1

    def ingerir(self, b: Bitacora) -> int:
        """Pasa a la bitácora las líneas nuevas de los logs del proxy y del resolvedor."""
        n = 0
        marca = self.dir_logs / '.ingerido.json'
        hechos = json.loads(marca.read_text()) if marca.exists() else {}
        for nombre, tipo_fuente in (('proxy.jsonl', 'proxy'), ('dns.jsonl', 'dns')):
            p = self.dir_logs / nombre
            if not p.exists():
                continue
            lineas = p.read_text(encoding='utf-8').splitlines()
            for linea in lineas[hechos.get(nombre, 0) :]:
                e = enmascarar_obj(json.loads(linea))  # defensa si el log trajo algo crudo
                if tipo_fuente == 'dns' and e.get('respuesta') == 'ok':
                    continue  # solo se anotan los nombres negados
                bloqueo = e.get('evento') == 'bloqueo' or e.get('respuesta') == 'NXDOMAIN'
                b.anotar(
                    'bloqueo' if bloqueo else 'accion',
                    fuente=f'compuerta.{tipo_fuente}',
                    objetivo=e.get('host') or e.get('nombre'),
                    detalle=e,
                )
                n += 1
            hechos[nombre] = len(lineas)
        marca.write_text(json.dumps(hechos))
        return n


def ejecutar(
    compuerta: Compuerta,
    imagen: str,
    argv: list[str],
    directo: bool = False,
    montajes: dict[str, str] | None = None,
    timeout: int = 1800,
    extra: list[str] | None = None,
    entrada: str | None = None,
    inactividad: int | None = None,
) -> subprocess.CompletedProcess:
    """Corre una herramienta detrás de la compuerta. La herramienta no puede tocar el
    cortafuegos (sin capacidades) ni salir por otro lado (comparte la red de la compuerta)."""
    args = [
        'run',
        '--rm',
        '--network',
        f'container:{compuerta.nombre}',
        '--cap-drop',
        'ALL',
        '--security-opt',
        'no-new-privileges',
        '--read-only',
        '--tmpfs',
        '/tmp:rw,size=256m',
        '--user',
        f'{UID_DIRECTO if directo else UID_HTTP}:{UID_DIRECTO if directo else UID_HTTP}',
        '-v',
        f'{compuerta.dir_logs / "ca.pem"}:/salvo/ca.pem:ro',
        '-v',
        f'{compuerta.resolv}:/etc/resolv.conf:ro',
        '-e',
        'SSL_CERT_FILE=/salvo/ca.pem',
        '-e',
        'REQUESTS_CA_BUNDLE=/salvo/ca.pem',
        '-e',
        'NODE_EXTRA_CA_CERTS=/salvo/ca.pem',
    ]
    if not directo:
        for v in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'):
            args += ['-e', f'{v}={PROXY}']
    for origen, destino in (montajes or {}).items():
        args += ['-v', f'{origen}:{destino}']
    if entrada is not None:
        args.append('-i')  # secretos por stdin: nunca en argv (visible en `ps` y en la bitácora)
    args += extra or []
    if directo or inactividad is None:
        return subprocess.run(
            ['docker', *args, imagen, *argv],
            capture_output=True,
            text=True,
            timeout=timeout,
            input=entrada,
        )
    nombre = f'salvo-herr-{uuid.uuid4().hex[:12]}'
    return _con_vigilante(
        ['docker', *args, '--name', nombre, imagen, *argv],
        nombre,
        compuerta.dir_logs / 'proxy.jsonl',
        inactividad,
        timeout,
        entrada,
    )


def _con_vigilante(
    cmd: list[str], nombre: str, log: Path, inactividad: int, timeout: int, entrada: str | None
) -> subprocess.CompletedProcess:
    """Corre la herramienta y la mata si su tráfico por el proxy se detiene `inactividad`
    segundos. Una plantilla que deja una petición a medias (anuncia un cuerpo que nunca
    manda) cuelga a la herramienta para siempre; sin esto, el barrido esperaría hasta el
    timeout global. Lo ya escrito en stdout se conserva."""
    import tempfile

    with tempfile.TemporaryFile('w+') as out, tempfile.TemporaryFile('w+') as err:
        p = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if entrada is not None else None,
            stdout=out,
            stderr=err,
            text=True,
        )
        if entrada is not None:
            p.stdin.write(entrada)
            p.stdin.close()
        inicio = ultimo = time.monotonic()
        tam = log.stat().st_size if log.exists() else 0
        motivo = None
        while p.poll() is None:
            time.sleep(min(2, max(inactividad / 4, 0.2)))
            ahora = time.monotonic()
            t = log.stat().st_size if log.exists() else 0
            if t != tam:
                tam, ultimo = t, ahora
            if ahora - ultimo > inactividad:
                motivo = (
                    f'sin tráfico por el proxy durante {inactividad} s: se detuvo la herramienta'
                )
            elif ahora - inicio > timeout:
                motivo = f'superó el tiempo máximo de {timeout} s'
            if motivo:
                _docker('kill', nombre, check=False)
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()  # el cliente docker no salió solo: se corta igual
                    p.wait()
                break
        out.seek(0)
        err.seek(0)
        stderr = err.read()
        if motivo:
            stderr += f'\nsalvoconducto: {motivo}'
        return subprocess.CompletedProcess(cmd, -9 if motivo else p.returncode, out.read(), stderr)
