"""Rutas de un encargo. Por defecto viven FUERA de cualquier repo, en
$XDG_DATA_HOME/salvoconducto/encargos/<auth_id>/ (Ley 1581: datos del cliente mínimos y
protegidos; los reportes reales nunca se commitean)."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

_ID = re.compile(r'^AUT-\d{8}-[0-9a-f]{6}$')


def dir_encargos() -> Path:
    if v := os.environ.get('SALVOCONDUCTO_ENCARGOS'):
        return Path(v).expanduser().resolve()
    base = os.environ.get('XDG_DATA_HOME') or str(Path.home() / '.local' / 'share')
    return Path(base) / 'salvoconducto' / 'encargos'


@dataclass(frozen=True)
class Encargo:
    raiz: Path

    @classmethod
    def de(cls, auth_id: str, base: Path | None = None) -> Encargo:
        if not _ID.match(auth_id):
            raise ValueError(f'id de autorización inválido: {auth_id!r} (AUT-AAAAMMDD-xxxxxx)')
        return cls((base or dir_encargos()) / auth_id)

    @property
    def id(self) -> str:
        return self.raiz.name

    @property
    def autorizacion(self) -> Path:
        return self.raiz / 'autorizacion.yml'

    @property
    def control(self) -> Path:
        return self.raiz / 'control.yml'

    @property
    def plan(self) -> Path:
        return self.raiz / 'plan.json'

    @property
    def bitacora(self) -> Path:
        return self.raiz / 'bitacora'

    @property
    def anexos(self) -> Path:
        return self.raiz / 'anexos'

    @property
    def evidencia(self) -> Path:
        return self.raiz / 'evidencia'

    @property
    def reportes(self) -> Path:
        return self.raiz / 'reportes'

    def crear(self) -> None:
        for d in (self.raiz, self.bitacora, self.anexos, self.evidencia, self.reportes):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.raiz, 0o700)
        _excluir_de_git(self.raiz)


def _excluir_de_git(ruta: Path) -> None:
    """Si el encargo cae dentro de un repo git, lo agrega a .git/info/exclude."""
    try:
        top = subprocess.run(
            ['git', '-C', str(ruta), 'rev-parse', '--show-toplevel'],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return
    exclude = Path(top) / '.git' / 'info' / 'exclude'
    rel = '/' + str(ruta.relative_to(top).parent) + '/'
    previo = exclude.read_text(encoding='utf-8') if exclude.exists() else ''
    if rel not in previo.splitlines():
        exclude.parent.mkdir(parents=True, exist_ok=True)
        with exclude.open('a', encoding='utf-8') as f:
            f.write(f'\n# salvoconducto: encargos reales, nunca al repo\n{rel}\n')
