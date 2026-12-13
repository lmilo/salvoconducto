# First engagement

The flow runs from reconnaissance to close. Nothing active runs without a signed
authorisation **and** a proof of control. To practise first, use the [lab](lab.md).

## 1. Reconnaissance (passive)

```bash
salvoconducto pasivo client.com
```

Only passive sources written into the code (public DNS, RDAP, CT, Wayback, `security.txt`,
a GET to the home page, a TLS handshake). No path walking, no ports.

## 2. Free prior notice and first contact

If something critical shows up, it is reported **free and separately** from any offer:

```bash
salvoconducto contacto borrador client.com
```

A linter blocks pay-gated deadlines, threats to publish and exploitable detail. The tool
**never** sends email: you decide how and when.

## 3. Authorise

```bash
salvoconducto autorizacion nueva    # creates autorizacion.yml from a template
salvoconducto autorizacion validar <id>
salvoconducto autorizacion documento <id>              # the readable PDF/MD to sign
salvoconducto autorizacion firmada <id> <file> --tipo manuscrita --declaracion "…"
```

The template covers parties, signatory authority, scope, techniques, schedule, emergency
stop, personal data and the agreed signature. Legal templates **must be reviewed by a
lawyer** before a real case.

## 4. Prove control

The client publishes a token (DNS TXT or `/.well-known/`) tied to the **document hash**: if
anyone widens the scope, it stops validating.

```bash
salvoconducto control token <id>       # gives you the value to publish
salvoconducto control verificar <id>
```

## 5. Plan and run

```bash
salvoconducto plan <id>            # the guardian resolves, detects providers and shared IPs
salvoconducto compuerta abrir <id>
salvoconducto barrido <id> --hasta-nivel 3     # N2 discovery, N3 vulnerabilities
salvoconducto request <id> <request.yml>       # recorded IDOR/logic tests
```

The N5 techniques with an executor (`auth.fuerza_bruta`, `explotacion.escritura`) require a
**double gate**: first a `--simulacro`, then the real run with `--confirmar <id>`.

## 6. Findings, coverage and report

```bash
salvoconducto hallazgos <id>
salvoconducto cobertura <id>
salvoconducto reporte <id> --formato todos     # md, html and pdf
```

A scanner's claim stays `sin_verificar` until reproduced with written steps. A control that
was not tested never reads "pass".

When done, follow the [close](close.md).
