# Close

Closing delivers the package and **destroys the evidence key**: afterwards the CLI runs
nothing more against that engagement.

## 1. Final report

```bash
salvoconducto reporte <id> --formato todos
```

Plain-language summary for the business owner, remediation in prioritised packages with
reference hours, scope and exclusions with reasons, confirmed findings apart from flagged
ones, a coverage matrix and an integrity seal. The HTML is a single file; the PDF comes
from the same HTML (`pdf` extra).

## 2. Log

```bash
salvoconducto bitacora verificar <id>
salvoconducto bitacora sellar <id>
salvoconducto bitacora exportar <id>
```

JSONL chained by SHA-256, Ed25519 checkpoints and RFC 3161 time stamps. The package ships a
`verificar.py` that needs only Python: the client can check integrity without the tool.

## 3. Close

```bash
salvoconducto cerrar <id> --confirmar <id>
```

Shuts the gate, **requires an intact log**, destroys the evidence key (the age pieces become
unreadable), seals and exports the final package. Deleting the engagement is destroying the
key: there is no copy.

## Keeping the norms current

Between engagements, confirm the laws the engine relies on have not changed:

```bash
salvoconducto actualizar --normas       # report at reportes/normas-<date>.md
```

It downloads each official source (without following redirects off-domain), compares against
the stored fingerprint, and flags what changed and whether a norm's authorisation literal no
longer appears. It never edits the norms: a person reviews the report.
