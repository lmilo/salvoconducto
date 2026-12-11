# Aislamiento de red, bitácora, herramientas activas, reportes y nombres: investigación (2026-12-10)

Complementa `~/Documents/Personal/asesor-seguridad/investigacion/herramientas-2026-12-10.md` (baluarte). **No repite** lo que ese archivo ya verificó: ZAP, Nuclei y nuclei-templates, testssl.sh, MDN Observatory, Nikto, sqlmap, WPScan, Wordfence, TruffleHog/Betterleaks como escáneres de repos, etc. Aquí solo se suma lo que falta.

## Método

- **`gh api repos/<o>/<r>`**: licencia SPDX, `archived`, último push y estrellas. **`gh api repos/<o>/<r>/releases/latest`**: tag y fecha (si no hay releases, `tags?per_page=1`). Todo se corrió hoy.
- **PyPI**: `https://pypi.org/pypi/<p>/json` (versión, fecha de subida, licencia o clasificador). **npm**: `registry.npmjs.org/<p>/latest`.
- **mise / aqua**: HTTP 200/404 de `raw.githubusercontent.com/jdx/mise/main/registry/<t>.toml` y de `aquaproj/aqua-registry/main/pkgs/<o>/<r>/registry.yaml`.
- **Docs oficiales**: WebFetch, o grep del README o de la doc dentro del repo, vía `gh api repos/<o>/<r>/contents/<ruta>`.
- **Leyes**: el texto de la Secretaría del Senado se bajó con `curl` (ver §2.3). El Decreto 2364 salió del normograma de MinTIC, porque Función Pública falló por TLS (`unable to verify the first certificate`).
- `[NV]` = no verificado en esta sesión.
- No se hizo **ninguna** petición a objetivos ni pruebas contra terceros: solo documentación, metadatos de repos y PyPI.

---

## 1. Aislamiento de red que haga cumplir el alcance de verdad

### 1.0 Por qué el hook de regex no basta

Un hook `PreToolUse` que lee el comando con regex se evade, entre otras formas, con:
- `python -c` armando la URL;
- IP literal o en decimal/hex (`http://3232235777`);
- base64 o `eval`;
- un script escrito a disco y ejecutado después;
- una herramienta que sigue una redirección;
- un DNS que cambia de respuesta (rebinding).

El alcance solo se cumple de verdad en el **plano de red**, es decir, en dónde pueden salir los paquetes. El texto del comando no sirve para eso.

### 1.a Contenedor sin salida + compuerta con nftables

**Lo verificado en la documentación de Docker:**

| Pieza | Qué dice la doc | Fuente |
|---|---|---|
| Red `--internal` (en Compose: `internal: true`) | "Containers on an internal network may communicate between each other, but not with any other network, as no default route is configured and firewall rules are set up to drop all traffic to or from other networks." **Ojo:** "Communication with the gateway IP address (and thus appropriately configured host services) is possible, and the host may communicate with any container IP directly." | https://docs.docker.com/reference/cli/docker/network/create/ |
| Cadena `DOCKER-USER` | "A placeholder for user-defined rules that will be processed before rules in the `DOCKER-FORWARD` and `DOCKER` chains." Ejemplo: `iptables -I DOCKER-USER -i ext_if ! -s 192.0.2.2 -j DROP` | https://docs.docker.com/engine/network/firewall-iptables/ |
| Backend nftables de Docker | "experimental nftables backend"; "Docker does not enable IP forwarding" en ese modo | https://docs.docker.com/engine/network/packet-filtering-firewalls/ |
| Rootless: drivers de red | `slirp4netns` (por defecto si está instalado), `gvisor-tap-vsock` (por defecto si no), `pasta` (experimental), `lxc-user-nic` (experimental) | https://docs.docker.com/engine/security/rootless/troubleshoot/ |
| Rootless: capacidades | "Capabilities added with `--cap-add` apply only to resources governed by the container's user namespace." La IP de `docker inspect` "is namespaced inside RootlessKit's network namespace". `--net=host` evita la pila de usuario desde Engine v29.5 y comparte el netns del host ("may not be desirable for security reasons") | misma URL |
| Rootless y `--internal` | La doc no lo trata `[NV]` | — |

**Patrón recomendado: un "sidecar de red" con netns compartido.** Funciona igual con rootful y con rootless, y no toca el host.

1. **Contenedor `compuerta`.** Lleva `--cap-add NET_ADMIN` y es el único que tiene la capacidad. Corre tres cosas, todas en su netns:
   - **nftables** con `policy drop` en `output`. Permite solo `ip daddr @alcance_v4 tcp dport @puertos` (más v6), loopback y el resolvedor propio.
   - **Un resolvedor propio.** Responde **solo** los nombres del alcance, con las IP fijadas. A todo lo demás le da NXDOMAIN o REFUSED. Así se mata el DNS rebinding y el túnel DNS.
   - **El proxy HTTP de §1.b.**
2. **Contenedores de herramientas** (nuclei, katana, ffuf, naabu…). Se lanzan con `--network container:compuerta`, **sin** `NET_ADMIN` ni `NET_RAW` (`--cap-drop ALL`). Así comparten el netns y heredan sus reglas sin poder cambiarlas.
3. **El controlador** (la CLI en Python, fuera de los contenedores) es el dueño de los sets nftables. Hace tres cosas:
   - Los llena desde la autorización validada.
   - Los **vacía** cuando vence la autorización o se cierra la ventana horaria: un interruptor que corta incluso a mitad de una corrida.
   - Lee contadores y log (`log prefix`) para la bitácora.
4. **Rootless.** Funciona porque el netns de la compuerta pertenece al user namespace del contenedor, y la doc dice que `--cap-add` aplica sobre lo que gobierna ese userns. `[NV en práctica: no se probó en esta máquina]`.
5. **Sin Docker.** `unshare -rn` (o `bwrap --unshare-net`) más `slirp4netns`/`pasta` y nftables dentro del netns. Es lo mismo que hace srt (§1.c), pero tendrías que mantenerlo tú.

`pyroute2` sirve para manejar netns, veth y rutas desde Python:

| | |
|---|---|
| Licencia | `GPL-2.0-or-later OR Apache-2.0` (PyPI), así que puedes elegir Apache |
| Versión | 0.9.7 (2026-10-23) |
| Repo | push 2026-12-08, `gh api repos/svinota/pyroute2` |
| Soporte nftables | Parcial `[NV]`. Para las reglas, más simple es llamar `nft -j -f -` (JSON) desde la compuerta |

**Referencia que conviene no copiar tal cual:** el devcontainer oficial de Claude Code (`anthropics/claude-code/.devcontainer/init-firewall.sh`) hace lista blanca con `ipset` + `iptables -P OUTPUT DROP`. Leído con `gh api`, tiene dos debilidades frente a tu modelo de amenaza:
- deja `iptables -A OUTPUT -p udp --dport 53 -j ACCEPT` **hacia cualquier destino**, lo que abre la puerta a un túnel DNS;
- el mismo contenedor que corre el código tiene `--cap-add=NET_ADMIN` y `NET_RAW` (en `devcontainer.json`), así que si el proceso logra ser root, puede vaciar las reglas.

La separación compuerta/herramientas de arriba corrige las dos.

**Qué garantiza esta capa:**
- ningún proceso de herramienta llega a una IP fuera del set, sin importar cómo arme la URL;
- sin DNS externo no hay rebinding ni exfiltración por DNS;
- el corte por vencimiento lo aplica el kernel.

**Qué no garantiza:**
- *IP compartida*: CDN o hosting compartido permiten cualquier vhost en esa IP. Para HTTP lo resuelve la capa 1.b; para escaneo de puertos, prohíbelo sobre IP compartidas;
- lo que se haga desde el host fuera de los contenedores (ver §1.c);
- el gateway de la red internal sigue siendo alcanzable: no expongas servicios del host en esa interfaz.

### 1.b Proxy de salida que aplica el alcance por petición

| Proxy | Licencia | Última release | Mantenimiento | Lo que aporta | Lo que no | Fuente |
|---|---|---|---|---|---|---|
| **mitmproxy** | MIT | v12.3.1 (2026-10-25) | Push 2026-12-08, 47k★ | Addon Python con hooks `http_connect`, `requestheaders`/`request`, `tls_clienthello`, `server_connect` ("Setting data.server.error kills the connection"), `dns_request`. `ClientHelloData.ignore_connection = True` reenvía TLS **sin interceptar** (CONNECT sin MITM). Opciones: `allow_hosts`/`ignore_hosts` (regex sobre IP o host), `block_list` (status 444 cierra sin respuesta), `block_private`, `connection_strategy` (`eager`/`lazy`), `dns_name_servers`, `dns_use_hosts_file`, `http3` (on por defecto: apágalo), `rawtcp` (on por defecto: apágalo). `Server.address` y `Server.sni` son atributos del dataclass `mitmproxy/connection.py` | Fijar la IP reescribiendo `data.server.address` en `server_connect` sale del código fuente, no de la doc `[NV en ejecución]`. Python ≥ 3.12 | https://docs.mitmproxy.org/stable/concepts/options/ · https://docs.mitmproxy.org/stable/api/events.html · `mitmproxy/tls.py` L123 · `pipx:mitmproxy` (atajo mise `mitmproxy`) |
| **Smokescreen** (Stripe) | MIT | v1.0.1 (2026-11-25), binarios linux/darwin + `SHA256SUMS` | Activo, push 2026-12-04; "We fix security issues and major bugs in both v1 and v2" | Proxy CONNECT anti-SSRF. **Resuelve él mismo** y rechaza IP no enrutables públicamente ("Each DNS answer is evaluated separately"). Flags `--allow-range`/`--deny-range`/`--allow-address`/`--deny-address`. ACL YAML por rol (mTLS) con modos open/report/enforce | Sin MITM ni inspección por petición (la doc no lo describe) `[NV]`. La ACL compara el hostname "as written": el control por IP va en los flags de rango. No está en aqua ni en mise: `github:stripe/smokescreen` | https://github.com/stripe/smokescreen |
| **srt proxy** (Anthropic) | Apache-2.0 | npm `@anthropic-ai/sandbox-runtime` 0.0.83 (2026-11-13) | Activo, push 2026-12-02 | `srt proxy` termina cada CONNECT y consulta a un **decisor externo** (proceso propio). **Resolved-address check**: "resolves it once, drops any address in a denied set" (loopback, link-local, metadata cloud…) y conecta a esa IP, con lo que neutraliza el rebinding. `network.deniedResolvedAddresses` para sumar rangos privados. `filterRequest` por petición | Node/Bun, no Python. Diseñado para agentes: lo que permite es una lista de dominios, no IP+puerto del alcance | https://github.com/anthropics/sandbox-runtime (README, secciones "Resolved-address check" y `srt proxy`) |
| Squid | GPL-2.0 | SQUID_7_8 (2026-10-30) | Activo | `ssl_bump peek` + `splice` decide por SNI sin descifrar; `acl ssl::server_name` | La doc advierte: "all your decisions will be based on what the TLS client has told you". La ACL no resuelve DNS. Pesado de configurar | https://wiki.squid-cache.org/Features/SslPeekAndSplice |
| tinyproxy | GPL-2.0 | 1.11.3 (2026-03-07) | Activo | Filtro por dominio y regex | Sin fijar IP, sin hooks: **descartar** | `gh api repos/tinyproxy/tinyproxy` |

**Cómo aplicarlo en el proxy (mitmproxy):**
- **`http_connect`**: rechaza (403) si `flow.request.host` no está en el alcance.
- **`tls_clienthello`**: si el SNI no coincide con el host del CONNECT, `data.ignore_connection = False` y matar. Si coincide y no quieres MITM, `ignore_connection = True`.
- **`server_connect`**: sustituye la dirección por la **IP fijada** del alcance y mata si no hay. Requiere probarlo en el laboratorio `[NV]`.
- **`request`**: reverifica `Host` contra el alcance (frena el domain fronting cuando hay MITM), anota en la bitácora y aplica el ritmo.
- **`response`**: si es 3xx con `Location` fuera del alcance, no la sigas tú. Anótala como hallazgo de alcance. Igual, la siguiente petición la frenarían el proxy y nftables.
- **Modo MITM** (CA propia, montada solo en los contenedores de herramientas): da evidencia completa (petición y respuesta) y un control de `Host` real. Es lo que recomiendo para la fase activa.

### 1.c Sandbox de Claude Code: qué garantiza y qué no

Fuente principal: https://code.claude.com/docs/en/sandboxing (leída completa).

| Aspecto | Lo que dice la doc |
|---|---|
| Tecnología en Linux | `bubblewrap` para el filesystem; el comando corre "in a separate network namespace that has no connection to your network"; `socat` lo enlaza al proxy, que corre **fuera** del sandbox; seccomp opcional para bloquear sockets Unix. Está construido sobre `@anthropic-ai/sandbox-runtime` |
| Filtro de red | El proxy "checks the hostname of each connection against your allowed and denied domains"; "by default, does not terminate or inspect TLS traffic". UDP, QUIC e ICMP no salen. Herramientas que ignoran `HTTP(S)_PROXY` no conectan ("Network is unreachable"). Desde v2.1.284 el proxy rechaza hostnames que resuelven a direcciones locales |
| Limitación declarada | "code running inside the sandbox can potentially use domain fronting … to reach hosts outside the allowlist" si hay dominios amplios; "Sandboxing reduces risk but is not a complete isolation boundary" |
| Qué cubre | "Bash, PowerShell, and Monitor commands and the processes they start". **No cubre**: "Claude's file tools, MCP servers, and command hooks", ni "local MCP servers, plugin monitors, LSP servers, status line". WebFetch y WebSearch van por permisos, no por el sandbox |
| Escape | `dangerouslyDisableSandbox` (el reintento sin sandbox). En `bypassPermissions` "runs without a prompt". Se apaga con `sandbox.allowUnsandboxedCommands: false`. `excludedCommands` "runs with your full access" |
| Claves | `sandbox.enabled`, `failIfUnavailable`, `allowUnsandboxedCommands`, `excludedCommands`, `autoAllowBashIfSandboxed`, `network.allowedDomains`/`deniedDomains`/`strictAllowlist`/`allowManagedDomainsOnly`, `network.allowUnixSockets`/`allowAllUnixSockets`/`allowLocalBinding`, `network.tlsTerminate` (experimental), `filesystem.allowWrite`/`denyWrite`/`denyRead`/`allowRead`, `enableWeakerNestedSandbox`, `allowNestedUserNamespaces` |
| Docker dentro del sandbox | "allowing access to `/var/run/docker.sock` effectively grants access to the host system": dar el socket de Docker anula el sandbox |
| Managed settings | Sí lo imponen: `{"sandbox":{"enabled":true,"failIfUnavailable":true,"allowUnsandboxedCommands":false}}`; con eso el sandbox queda "admin-required" y el `.claude/settings.json` del repo no lo afloja. Se entrega por MDM o por server-managed settings de claude.ai |
| Ubuntu (tu máquina) | Si `kernel.apparmor_restrict_unprivileged_userns = 1`, bubblewrap no arranca y, sin `failIfUnavailable`, **los comandos corren sin sandbox** |

**¿Puede un plugin imponer el sandbox?** **No.**
- El manifiesto `plugin.json` no tiene claves de `sandbox` ni de `permissions`. El campo `network.hosts` "doesn't allow or block any host": es solo declarativo (https://code.claude.com/docs/en/plugins-reference, tabla Fields).
- Lo que el plugin sí puede hacer: que la CLI (`doctor`) **verifique** la configuración efectiva y se niegue a abrir la compuerta si el sandbox no está activo. Esa verificación es la del binario, no la del prompt.

**Hooks `PreToolUse` de un plugin:**

| Pregunta | Respuesta | Fuente |
|---|---|---|
| ¿El "deny" de un hook vale en todos los modos? | Sí: "a hook's `"deny"` holds in every permission mode" | https://code.claude.com/docs/en/hooks-guide#hooks-and-permission-modes |
| ¿El usuario puede desactivarlo? | Sí, de tres formas: `"disableAllHooks": true` en sus settings, `--settings '{"disableAllHooks": true}'`, o deshabilitando el plugin en `enabledPlugins`. "There is no way to disable an individual hook while keeping it in the configuration." Solo `allowManagedHooksOnly` / `disableAllHooks` a nivel *managed* lo impiden | https://code.claude.com/docs/en/hooks#disable-or-remove-hooks · settings-reference#allowmanagedhooksonly |
| ¿El agente puede desactivarlo? | Solo si escribe un archivo de settings. Escribir en `.claude/` o `~/.claude/` es "protected path": se pregunta en `default`/`acceptEdits`, se niega en `dontAsk` y **se permite en `bypassPermissions`**. Con `permissions.blockWritesOutsideWorkingDirectories` se rechaza en todos los modos | https://code.claude.com/docs/en/permission-modes#protected-paths · errors#writes-to-claude-code-settings-files-are-blocked |
| `disableBypassPermissionsMode` | `"permissions": {"disableBypassPermissionsMode": "disable"}` impide el modo bypass e ignora `--dangerously-skip-permissions`. Scope: cualquier archivo, típicamente managed | https://code.claude.com/docs/en/settings-reference#permissions-disablebypasspermissionsmode |

**Conclusión de §1.c.** El sandbox de Claude Code y el hook **reducen** el riesgo del lado del agente, pero el usuario los controla y, sin managed settings, los puede apagar. Para un repo público, la única garantía que no depende de la configuración de Claude Code es que **las herramientas activas solo corran dentro de la compuerta de §1.a**. Además, el binario no debe abrir la compuerta si no se cumplen las condiciones.

### 1.d Defensa contra DNS rebinding en el propio código Python

| Pieza | Dato verificado | Fuente |
|---|---|---|
| httpx | 0.29.0 (2026-11-26), BSD-3-Clause, Python ≥ 3.10, depende de `httpcore==1.*` | PyPI · `gh api repos/encode/httpx/releases/latest` · `pyproject.toml` |
| Extensión `sni_hostname` | "If you want to connect to an explicit IP address rather than using the standard DNS hostname lookup, then you'll need to use this request extension". Ejemplo: `client.get("https://185.199.108.153/path", headers={"Host": "www.encode.io"}, extensions={"sni_hostname": "www.encode.io"})`. El certificado se valida contra el nombre, no contra la IP | `encode/httpx/docs/advanced/extensions.md` |
| `httpcore.NetworkBackend` | Backend propio con `connect_tcp(host, port, …)`. El lugar limpio para "resolver una vez → validar → conectar a la IP fijada" sin reescribir URLs. `httpcore.ConnectionPool(network_backend=…)` | `encode/httpcore/docs/network-backends.md` (L213-221) |
| `socket_options` | Expuesto en `httpx.HTTPTransport` (`_transports/default.py`); sirve para `SO_MARK`/`SO_BINDTODEVICE`, no para fijar DNS | ídem |
| dnspython | 2.9.2 (2026-11-03), ISC, Python ≥ 3.11: resolvedor explícito, TTL visible, DNSSEC | PyPI |

**Receta.** Va en el guardián, para todo lo que la CLI haga directamente (comprobación del token, GET de la portada, verificaciones):
1. Resuelve con `dnspython` (A/AAAA y la cadena CNAME completa). Guarda la respuesta y su TTL en la bitácora.
2. Rechaza la IP si es `is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved` o `is_unspecified` (módulo `ipaddress` de la stdlib), si es `100.64.0.0/10`, si es metadata cloud, o si no está en el set autorizado de esa corrida.
3. Si la cadena CNAME termina en un proveedor (Shopify, CDN…), aplica la regla de exclusión por proveedor (ver `proveedores-y-pasivo-2026-12-10.md`).
4. Conecta **a la IP** con `sni_hostname` + `Host`. Lo cómodo es un `NetworkBackend` que ignore el `host` recibido y use la IP fijada.
5. No sigas redirecciones (`follow_redirects=False`, que es el valor por defecto en httpx). Cada `Location` vuelve a pasar por el guardián.
6. Antes de cada corrida activa (y cada N minutos), vuelve a resolver. Si la IP **cambió**, la corrida se detiene y pide reconfirmación: una IP nueva no está cubierta por la prueba de control.

---

## 2. Bitácora a prueba de manipulación y valor probatorio

### 2.1 Librerías y servicios

| Pieza | Licencia | Versión / estado | Nota | Fuente |
|---|---|---|---|---|
| `cryptography` (Ed25519, SHA-256, Fernet) | `Apache-2.0 OR BSD-3-Clause` | 51.0.1 (2026-12-04) | `Ed25519PrivateKey` en `hazmat.primitives.asymmetric.ed25519` | PyPI · `docs/hazmat/primitives/asymmetric/ed25519.rst` |
| `rfc3161-client` (Trail of Bits) | Apache-2.0 | v1.0.9 (2026-09-14); push 2026-12-07 | `TimestampRequestBuilder`, `decode_timestamp_response`, `VerifierBuilder`. "Network activity must be handled" por ti (haces el POST) | `gh api repos/trailofbits/rfc3161-client` · README |
| `rfc3161ng` | MIT | 2.1.3 (2020-10-30) | Abandonado: **descartar** | PyPI · `trbs/rfc3161ng` (push 2023) |
| `tsp-client` | Apache-2.0 | 0.2.1 (2024-12-01) | Poco uso (9★): **alternativa menor** | PyPI · `pyauth/tsp-client` |
| OpenTimestamps (`opentimestamps`, `opentimestamps-client`) | LGPL-3.0-or-later | 0.5.0 / 0.8.0 (2026-10-27), Python ≥ 3.11 | Solo se envía el hash. Confirma "in a few hours". "to *verify* timestamps you need a local Bitcoin Core node (a pruned node is fine)". `ots upgrade` completa la prueba. Calendarios gratis | PyPI · README de `opentimestamps-client` · https://opentimestamps.org/ |
| Sigstore Rekor | Apache-2.0 | v1.6.5 (2026-11-22) | Público: "entries are never mutated or removed". `sigstore-python` 4.6.0 (Apache-2.0) | https://docs.sigstore.dev/logging/overview/ · PyPI |

**TSA RFC 3161 gratuitos:**

| TSA | URL | Términos verificados | Fuente |
|---|---|---|---|
| FreeTSA | `https://freetsa.org/tsr` (también TCP 318 y .onion); certificados en `https://freetsa.org/files/tsa.crt` y `cacert.pem` | sha1/224/256/384/512. "provided on a best-effort basis, without any guarantee of availability"; "a maximum of one timestamping request per second per IP address"; "may be used for commercial purposes"; "The hashes of timestamped data are not stored"; guarda la IP para detectar abuso. No dice nada sobre reconocimiento legal | https://www.freetsa.org/index_en.php · https://www.freetsa.org/freetsa.html |
| Sectigo | `http://timestamp.sectigo.com`; eIDAS cualificado: `http://timestamp.sectigo.com/qualified` | RFC 3161 y Authenticode; pide "15 seconds or more between each one" en lotes; no dice si es gratis | https://www.sectigo.com/resource-library/time-stamping-server |
| DigiCert | `http://timestamp.digicert.com` | Solo por buscador: la URL de su KB dio 404. Términos `[NV]` | búsqueda web (knowledge.digicert.com) |

**¿Rekor para la bitácora? No, por defecto.**
- Es público e inmutable. Aunque solo subas un hash, el registro queda ligado a tu llave o identidad: con firma *keyless*, el certificado lleva tu identidad OIDC. Además, la cadencia de las entradas revela cuándo estuviste auditando.
- Eso choca con la confidencialidad que pacta la autorización y con la Ley 1581 si la identidad es de una persona natural.
- Solo tendría sentido con una instancia privada ("can also be run on its own"), y entonces deja de aportar un tercero independiente.

### 2.2 Diseño mínimo recomendado

1. **JSONL encadenado.** Cada línea lleva `seq`, `ts` (UTC RFC 3339, más reloj monotónico para el orden), `prev`, `auth_id`, `operador`, `objetivo` (host + IP fijada), `tecnica` (ID de catálogo), `herramienta` + versión + hash del binario o digest de imagen, `argv` saneado, `resultado` (hash del artefacto de evidencia) y `motivo_bloqueo` si el guardián lo negó.
   - `hash = SHA-256(JCS(entrada sin hash))`. JCS es el JSON canónico del RFC 8785 `[NV librería: canonicaljson/rfc8785]`.
   - **Los bloqueos también se anotan**: prueban que el guardián funcionó.
2. **Puntos de control firmados.** Al abrir y cerrar cada sesión, y cada N entradas, se escribe `checkpoint = {seq, head_hash, auth_id}` firmado con **Ed25519** (`cryptography`). La llave privada del operador va cifrada en reposo. La llave pública **va dentro de la autorización firmada** (ver 2.3).
3. **Sello de tiempo externo** del `head_hash` de cada checkpoint de cierre. Se usan **dos TSA distintos** (FreeTSA + Sectigo) con `rfc3161-client`, respetando 1 req/s y 15 s; los `.tsr` se guardan junto a la bitácora. OpenTimestamps es una opción para el cierre del contrato: no depende de una CA, pero verificarlo requiere un nodo Bitcoin.
4. **Testigo del cliente.** Al cerrar cada sesión, la herramienta redacta (sin enviarlo solo) un correo al contacto de emergencia del cliente con `auth_id`, rango de `seq` y `head_hash`. Que la contraparte tenga el hash es la prueba más fuerte, sale gratis y la entiende un juez.
5. **Exportación.** Un paquete con `bitacora.jsonl`, `checkpoints.jsonl`, los `.tsr`, las cadenas de certificados de los TSA, la llave pública y un `verificar.py` autocontenido (o `auditoria verificar paquete.zip`). Debe entregarse en el formato original, por el CGP art. 247 (ver 2.3).

### 2.3 Qué exige la ley colombiana (texto oficial leído hoy)

Ley 527 de 1999, de http://www.secretariasenado.gov.co/senado/basedoc/ley_0527_1999.html:

| Norma | Texto (extracto literal) | Qué implica para el diseño |
|---|---|---|
| Ley 527 art. 2 lit. c y d | La firma digital es un valor que "permite determinar que este valor se ha obtenido exclusivamente con la clave del iniciador y que el mensaje inicial no ha sido modificado". Las entidades de certificación ofrecen "registro y estampado cronológico" | Ed25519 cumple la definición técnica de firma digital, pero **no** viene de una entidad acreditada |
| Art. 5 | "No se negarán efectos jurídicos, validez o fuerza obligatoria a todo tipo de información por la sola razón de que esté en forma de mensaje de datos." | La bitácora es un mensaje de datos válido |
| Art. 7 | La firma se satisface si "a) Se ha utilizado un método que permita identificar al iniciador … b) Que el método sea tanto confiable como apropiado para el propósito" | Identificar al operador (llave atada a la autorización) |
| Art. 8 lit. a | Original: "Existe alguna garantía confiable de que se ha conservado la integridad de la información, a partir del momento en que se generó por primera vez en su forma definitiva" | Esto es lo que da la cadena de hash + firma + TSA |
| Art. 9 | Es íntegra "si ésta ha permanecido completa e inalterada … El grado de confiabilidad requerido, será determinado a la luz de los fines" | Cuenta la proporcionalidad: no exige blockchain |
| Art. 10 | "Los mensajes de datos serán admisibles como medios de prueba" | — |
| Art. 11 | Se valora con "sana crítica" y con "la confiabilidad en la forma en la que se haya generado, archivado o comunicado el mensaje, la confiabilidad en la forma en que se haya conservado la integridad de la información, la forma en la que se identifique a su iniciador" | Los tres ejes del diseño: generación (guardián en código), conservación (cadena + TSA + testigo) e iniciador (llave en la autorización) |
| Art. 12 num. 3 | Conservar "toda información que permita determinar el origen, el destino del mensaje, la fecha y la hora" | Los campos `operador`, `objetivo` y `ts` son obligatorios |
| Art. 28 parágrafo | La firma digital equivale a la manuscrita si "1. Es única … 2. … verificada 3. … control exclusivo … 4. … si éstos son cambiados, la firma digital es invalidada 5. … conforme a las reglamentaciones" | La presunción plena exige certificado de una entidad acreditada; la llave Ed25519 propia no la tiene |
| Art. 30 num. 5 (mod. Decreto 19 de 2012, art. 161) | Las entidades acreditadas por ONAC pueden "Ofrecer o facilitar los servicios de registro y estampado cronológico" | FreeTSA y Sectigo **no** son entidades ONAC: su sello vale como indicio bajo sana crítica (art. 11), no como estampado de una entidad acreditada. Un TSA de una entidad colombiana acreditada sería la opción de pago `[NV: proveedores y precios]` |
| CGP (Ley 1564 de 2012) art. 247 | "Serán valorados como mensajes de datos los documentos que hayan sido aportados en el mismo formato en que fueron generados … La simple impresión en papel de un mensaje de datos será valorada de conformidad con las reglas generales de los documentos." | Exporta el JSONL original y el verificador, no solo un PDF. Fuente: `ley_1564_2012_pr008.html` en secretariasenado.gov.co |

Decreto 2364 de 2012 (firma electrónica), de https://normograma.mintic.gov.co/mintic/compilacion/docs/decreto_2364_2012.htm. Arts. 1 a 8 compilados en el Decreto 1074 de 2015, art. 2.2.2.47.x:

- **Art. 1**: la firma electrónica incluye "claves criptográficas privadas". Existe el "Acuerdo sobre el uso del mecanismo de firma electrónica".
- **Art. 4 (confiabilidad)**:
  1. "Los datos de creación de la firma, en el contexto en que son utilizados, corresponden exclusivamente al firmante";
  2. "Es posible detectar cualquier alteración no autorizada del mensaje de datos, hecha después del momento de la firma."
- **Art. 7**: "Salvo prueba en contrario, se presume que los mecanismos o técnicas de identificación personal" pactados por las partes cumplen los requisitos de firma electrónica.

**Consecuencia práctica (no es asesoría legal):** la plantilla de autorización debe traer una cláusula de **acuerdo sobre el mecanismo de firma electrónica**. Ahí el cliente acepta que:
1. la bitácora se firma con la llave Ed25519 cuya huella aparece en el documento;
2. la integridad se prueba con la cadena de hash y los sellos TSA;
3. recibirá el `head_hash` al cierre de cada sesión.

Con eso, el art. 7 del Decreto 2364 da una **presunción** de confiabilidad sin pagarle a una entidad de certificación. Que lo revise un abogado.

### 2.4 Cifrado en reposo y borrado

| Opción | Licencia | Versión | Pros y contras | Fuente |
|---|---|---|---|---|
| `age` (CLI) | BSD-3-Clause | v1.4.0 (2026-12-01) | Formato estándar y simple; atajo mise `age` → `aqua:FiloSottile/age` | `gh api repos/FiloSottile/age` · `jdx/mise/registry/age.toml` |
| `pyrage` (bindings de rage) | MIT | 1.4.0 (2026-08-23), push 2026-11-02, 97★ | Identidades `x25519` y `ssh`; formato age interoperable. Un solo mantenedor (woodruffw) | README · PyPI |
| `cryptography` Fernet | Apache/BSD | 51.0.1 | AES-128-CBC + HMAC-SHA256. La doc dice: "Fernet is ideal for encrypting data that easily fits in memory … message contents must be available in memory", lo que lo hace malo para capturas grandes | `docs/fernet.rst` |

**Recomendación:**
- Cifra cada artefacto de evidencia con **age** (formato abierto: el cliente lo puede descifrar con la CLI `age`). Usa una **llave por contrato**, `x25519`, generada con `pyrage`.
- **Destruir la llave** al cerrar el contrato equivale a borrar la evidencia (crypto-shredding).
- Sobrescribir no sirve en SSD. Lo dicen `man shred` ("assumes the file system and hardware overwrite data in place … many platforms operate otherwise") e `info coreutils 'shred invocation'` ("SSDs typically do wear leveling"; ambos leídos en esta máquina). Por eso, lo único que hay que borrar con certeza es una llave pequeña.
- Guarda la llave en el keyring del sistema o en un archivo `600` fuera del repo.

---

## 3. Herramientas activas por frente (solo lo que no cubrió baluarte)

Para todas las de ProjectDiscovery: `-duc` (desactiva la consulta de actualizaciones) y `-proxy` disponibles salvo que se diga otra cosa.

| Frente | Herramienta | Licencia | Última release | Estado | Instalación | Ritmo | Modo sin tráfico | Veredicto | Fuente |
|---|---|---|---|---|---|---|---|---|---|
| Subdominios pasivo | **subfinder** | MIT | v2.17.0 (2026-10-08) | Activa | `aqua:projectdiscovery/subfinder` (sin atajo mise) | `-rl`, `-rls` por proveedor | Es pasivo por diseño ("passive online sources"); `-nW/-active` resuelve (activo, apágalo antes de la compuerta) | **Usar** (pasivo) | README |
| Subdominios | amass | Apache-2.0 (LICENSE: "License: Apache2.0"; la API marca NOASSERTION) | v5.1.3 (2026-10-25) | Activa | atajo mise `amass` → `github:owasp-amass/amass` (no está en aqua) | `[NV]` | Mezcla OSINT y "active reconnaissance". La v5 usa arquitectura de motor + asset-db `[NV detalle]` | **Alternativa** (pesada) | README · `jdx/mise/registry/amass.toml` |
| Resolución y fuerza bruta DNS | **dnsx** | MIT | v1.3.1 (2026-08-31) | Activa | `github:projectdiscovery/dnsx` (no está en aqua) | `-rl` (por defecto desactivado), `-t` 100 | No; `-r` fija el resolvedor (apúntalo al de la compuerta) | **Usar** tras la compuerta | README |
| Sondeo HTTP | **httpx (PD)** | MIT | v1.13.1 (2026-12-07) | Muy activa | `aqua:projectdiscovery/httpx` | `-rl` (150 por defecto), `-rlm`, `-delay`, `-t` | No. Tiene `-allow`/`-deny` por IP/CIDR (capa extra) | **Usar** | README |
| Crawler | **katana** | MIT | v1.9.0 (2026-12-02) | Muy activa | `aqua:projectdiscovery/katana` | `-rl`, `-rlm`, `-hrl` (por host), `-rd`, `-c` | No. Tiene alcance propio `-cs`/`-fs (dn,rdn,fqdn)` y `-e private-ips,cdn` | **Usar** con `-fs fqdn` | README |
| Puertos | **naabu** | MIT | v2.8.0 (2026-12-02) | Muy activa | `aqua:projectdiscovery/naabu` | `-rate` (1000 por defecto: bájalo), `-c` | `-passive` (Shodan InternetDB, sin tocar al objetivo); `-exclude-cdn` (solo 80/443 en CDN/WAF); `-s c` (CONNECT) no requiere `NET_RAW` | **Usar** (con `-s c` dentro de la compuerta) | README |
| Puertos | nmap | **NPSL 0.95** (API: NOASSERTION) | tag v7.992 | Activa | Paquete del sistema o imagen | `--max-rate`, `-T` `[NV en esta sesión]` | `-sL` lista sin sondear `[NV]` | **No empaquetar ni integrarlo como dependencia.** La NPSL §3 considera obra derivada todo software que "Is designed specifically to execute Covered Software and parse the results", y exige que se distribuya bajo NPSL. La misma sección exime al software que ejecuta Nmap "that end user may have already installed". Si acaso: opcional, "trae tu nmap" | `gh api repos/nmap/nmap/contents/LICENSE` |
| Puertos | RustScan | GPL-3.0 | 2.4.1 (2025-02-23) | Release vieja (push 2026-12-07) | `github:bee-san/RustScan` (no está en aqua) | `--batch-size`, `--timeout`, `--tries`, `--ulimit` (`src/input.rs`) | No; por defecto lanza nmap (`--scripts`) | **Descartar** (solapa con naabu y arrastra nmap) | `gh api` |
| Fuzzing de contenido | **ffuf** | MIT | v2.3.0 (2026-09-09) | Activa | `aqua:ffuf/ffuf` | `-rate`, `-p` (retardo o rango), `-t` 40 | No | **Usar** (solo con la técnica "fuzzing de rutas" autorizada) | README |
| Fuzzing de contenido | feroxbuster | MIT | v2.14.0 (2026-11-12) | Activa | `github:epi052/feroxbuster` (no está en aqua; assets `.zip`) | `--rate-limit`, `--scan-limit`, `--time-limit`, `--parallel` (`src/parser.rs`) | No | **Alternativa** (recursiva) | `gh api` |
| API | **Schemathesis** | MIT | v4.35.3 (2026-12-09) | Muy activa | `pipx:schemathesis` / `uvx` | `--rate-limit "<n>/<s\|m\|h>"` o `auto` (Retry-After) | **`--dry-run` eliminado en v4** (MIGRATION.md). Cuidado: genera POST/PUT/DELETE, así que es destructivo por defecto. Filtra métodos (`--include-method` `[NV nombre exacto]`), `-n/--max-examples`, `--mode positive` | **Usar** solo con la técnica "escritura" autorizada o filtrado a GET | `docs/reference/cli.md` |
| JWT | jwt_tool | GPL-3.0 | v2.3.0 (2025-05-01) | Estancada (último push 2025-05) | `git clone` / Docker | "Rate-limiting for all attacks" (README) | Las pruebas offline (`-T`, `-X a`, `-C` cracking) no generan tráfico; el modo escaneo sí. El ataque JWKS spoof requiere alojar un JWKS en una URL pública | **Alternativa**. Mejor: chequeos propios offline en Python (alg `none`, HS débil, `kid`/`jku`) sobre tokens capturados y solo la reproducción final pasa por la compuerta | README |
| Correo | **checkdmarc** | Apache-2.0 | 6.0.4 (2026-10-13) | Activa (1 mantenedor) | `pipx:checkdmarc` | — | **Pasivo** (DNS: SPF, DMARC, BIMI, MTA-STS, TLS-RPT, DNSSEC); `--check-mx-tls` conecta a los MX, así que es activo y va tras la compuerta | **Usar** (pasivo) | README |
| WAF | wafw00f | BSD-3-Clause | v2.4.2 (2026-01-26) | Activa | `pipx:wafw00f` | `[NV]` | No. Primero "a _normal_ HTTP request" y, si no basta, "a number of (potentially malicious) HTTP requests" | **Usar solo tras la compuerta.** Antes de la firma, inferir el WAF de las cabeceras de la única petición GET | README |
| WordPress | **wpprobe** | MIT | v0.12.13 (2026-10-26) | Activa (push 2026-12-08) | `go install` / `github:Chocapikk/wpprobe` (no está en aqua) | `--rate-limit` | Modo `stealthy` (REST `?rest_route=/` + HTML, "minimal requests"); `bruteforce` e `hybrid` tocan rutas. BD de vulns de Wordfence pre-construida en su repo ("no API key is needed") | **Usar** en lugar de WPScan (MIT frente a licencia no OSI). Además, nuclei con `-tags wordpress` | README |
| Takeover | **nuclei-templates** `http/takeovers` (73 plantillas) + `dns/` (`azure-takeover-detection`, `detect-dangling-cname`, `elasticbeanstalk-takeover`) | MIT | (ver baluarte) | — | — | `-rl` | La parte DNS es casi pasiva | **Usar** | `gh api repos/projectdiscovery/nuclei-templates/contents/http/takeovers` |
| Takeover | subjack | MIT | v3.1.0 (2026-10-12) | Activa | `go install` (no está en aqua) | `-t` (hilos), `-timeout` | No. `-axfr`, `-ns`, `-ar` (ICMP) y `-mail` amplían; `-r` resolvedor (por defecto cae en `8.8.8.8`: **fíjalo** al de la compuerta) | **Alternativa** | README |
| Takeover | dnsReaper | **AGPL-3.0** | 2.0.3 (2025-10-06) | Baja | `pipx`/Docker | `--parallelism` | Puede leer zonas exportadas (`--bind-zone-file`) y APIs de DNS del cliente (Cloudflare, AWS…) **sin tocar el objetivo** | **Alternativa** solo sin modificar (subproceso). Útil si el cliente da acceso de lectura a su DNS | README |
| Referencia de takeover | can-i-take-over-xyz (`fingerprints.json`) | **CC-BY-4.0** | push 2025-02-08 | Baja | vendorizar con atribución | — | Datos | **Usar** como datos (con atribución) | `gh api` |
| Secretos en JS público | TruffleHog / Betterleaks (licencias y versiones en baluarte) sobre los JS **descargados** por katana | — | — | — | — | — | `trufflehog filesystem <dir>`. **Verificar el secreto contacta la API del proveedor con la credencial encontrada**: es usar una credencial ajena, terreno de la Ley 1273 (art. 269A) `[NV interpretación]`. Usa **`--no-verification`** (flag en `main.go` L60) o Betterleaks v1 (sin validar por defecto) | **Usar sin verificación**; la validación se hace con el cliente | `trufflesecurity/trufflehog/main.go` |

**Instalación.**
- No hay atajo mise para subfinder, dnsx, httpx, katana, naabu, ffuf, feroxbuster, schemathesis, checkdmarc ni wafw00f (todos dieron 404 en `jdx/mise/registry`). Usa el backend explícito (`aqua:` cuando aqua-registry tiene entrada, si no `github:`, `pipx:` o `go:`).
- **Recomendación:** imágenes de contenedor **por digest**, construidas por ti (FROM distroless o alpine + binario con checksum verificado), porque igual van a correr dentro de la compuerta (§1.a) y así heredan la lección del incidente de Trivy que documentó baluarte.

---

## 4. Reportes

| Pieza | Licencia | Versión | Dato clave | Fuente |
|---|---|---|---|---|
| `cvss` (Red Hat) | **LGPL-3.0+** | 3.6 (2025-08-04); último commit 2025-08-04 | **Soporta CVSS 4.0**: `from cvss import CVSS4`; `CVSS4('CVSS:4.0/AV:N/...')`; módulo `cvss/cvss4.py` con `clean_vector`, `scores`, `rh_vector`. LGPL usada como librería no contagia una app MIT/Apache | README.rst L27-49 · `gh api …/contents/cvss` |
| WeasyPrint | BSD-3-Clause | v70.0 (2026-09-08) | Deps Python: `pydyf`, `cffi`, `tinyhtml5`, `tinycss2`, `cssselect2`, `Pyphen`, `Pillow`, `fonttools[woff]`. **De sistema: Pango ≥ 1.44** (más HarfBuzz, fontconfig). Sin JS | `pyproject.toml` · `docs/first_steps.rst` |
| Playwright `page.pdf()` | Apache-2.0 | playwright-python 1.66.0 (2026-12-10) | Usa media `print`; descarga Chromium (pesado). Solo Chromium `[NV en la doc actual]` | `microsoft/playwright/docs/src/api/class-page.md` L3048 |
| Typst | Apache-2.0 | CLI v0.15.1 (2026-07-17); bindings PyPI `typst` 0.15.2 (2026-11-05, repo `messense/typst-py` Apache-2.0) | Binario único; atajo mise `typst` → `aqua:typst/typst`. Exige plantilla Typst, no HTML | `gh api` · PyPI · mise |

**Recomendación:**
- **WeasyPrint** para el PDF: reusa el HTML del reporte y la licencia es permisiva. La dependencia de Pango se resuelve con la imagen de contenedor del reportero.
- **Typst** como alternativa si quieres PDF de calidad tipográfica sin Pango.
- Playwright solo si el HTML necesita JS.

---

## 5. Laboratorios para el benchmark

| Lab | Licencia | Release | Imagen | Lista de retos legible por máquina | Fuente |
|---|---|---|---|---|---|
| **OWASP Juice Shop** | MIT | v20.5.0 (2026-11-28) | `bkimminich/juice-shop` (README: `docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop`) | **Sí**: `data/static/challenges.yml` (**118 retos**, campos `name`, `category`, `difficulty`, `key`, `tags` (90), `disabledEnv` (19), `mitigationUrl`). En vivo, `GET /api/Challenges` (solo `POST /api/Challenges` y `/:id` están en `denyAll`) da el estado de cada reto: sirve para medir el recall automáticamente | `gh api …/data/static/challenges.yml` · `server.ts` L403-404 |
| **OWASP crAPI** | Apache-2.0 | v1.1.6 (2025-09-30); push 2026-11-09 | `deploy/docker/docker-compose.yml` (y `docker-compose.minimal.yml`) | **Semi**: `docs/challenges.md` con 18 `### Challenge N` (BOLA, BFLA, mass assignment, SSRF, JWT forjado, NoSQLi, prompt injection en chatbot…). Hay que convertirlo a YAML propio | `gh api …/docs` |
| **DVWA** | GPL-3.0 | 2.5 (2025-01-29); push 2026-11-17 | `ghcr.io/digininja/dvwa` (se construye en cada commit) | **No** hay archivo de retos; los módulos son los directorios de `vulnerabilities/` (`api authbypass bac brute captcha cryptography csp csrf exec fi open_redirect sqli sqli_blind upload weak_id xss_d xss_r xss_s`) × 4 niveles de seguridad. Toca escribir el YAML a mano | `gh api …/contents/vulnerabilities` · README |

**Notas:**
- El GPL de DVWA no afecta porque solo lo corres.
- En las tres, **fija la imagen por digest** y expón el puerto solo en `127.0.0.1`.
- El objetivo del benchmark debe ser **un dominio local** (p. ej. `juice.lab.test`) resuelto por el resolvedor de la compuerta. Así la prueba recorre el mismo camino que una auditoría real (autorización → token en `/.well-known/` servido por un sidecar → compuerta).

---

## 6. Disponibilidad de nombres

Comandos: `gh api repos/lmilo/<n>` (404 = libre), `curl -s -o /dev/null -w '%{http_code}' https://pypi.org/pypi/<n>/json` (404 = libre) y `gh search repos <n> --limit 5`. Para los ocupados en PyPI, el resumen sale de su JSON.

**Todos están libres en `lmilo/`** (27/27 dieron 404).

| Nombre | PyPI | Qué ocupa PyPI / colisión notable en GitHub |
|---|---|---|
| venia | **libre** | GitHub: "Venia" es el storefront de referencia de Magento/Adobe (`magento/pwa-studio` 1080★, `adobe/aem-cif-guides-venia`); `Vincit/venia` 198★. Hay ruido de marca, pero en otro dominio |
| mandato | ocupado | `mandato` 0.2508.0 (2025-08-26) "ORMA's brother" |
| salvoconducto | **libre** | Sin colisiones con estrellas |
| consentido | **libre** | Sin colisiones relevantes (y en Colombia también significa "mimado") |
| fehaciente | **libre** | Sin colisiones |
| heraldo | **libre** | Repos personales con pocas estrellas |
| alcaide | ocupado | `alcaide` 0.2.0 (2026-11-01): "A deterministic, auditable prompt-injection firewall". **Colisión semántica directa** |
| pacto | ocupado | `pacto` 0.1.1 (2026-09-18); GitHub `thoughtworks/pacto` 398★ |
| aval | ocupado | `aval` 0.0b1 (2024); GitHub `pixel-point/aval` 1410★ |
| licencia | ocupado | `licencia` 0.1.1 (2019) |
| permisor | **libre** | Sin colisiones |
| rubrica | ocupado | `rubrica` 0.1.0 (2026-09-10): "Skill-based test suite generator for agentic systems" |
| rubrica-sec | **libre** | Un repo con 0★ |
| firmado | **libre** | Repos de firma XAdES/CFDI con pocas estrellas (dominio cercano) |
| atestigua | **libre** | **0 resultados** en GitHub |
| testigo | **libre** | `keeto/testigo` 6★ |
| pliego | **libre** | Repos con pocas estrellas |
| cuenta-clara | **libre** | `idatosabiertos/cuentas-claras` 1★ (transparencia) |
| exhorto | **libre** | Repos de juzgados con 0★ |
| consigna | **libre** | Repos de cursos con pocas estrellas |
| ronda | **libre** | `SpaceUY/HederaRonda` 15★ |
| sello | ocupado | `sello` 0.1.13 (2026-06-16): "Python SDK for Sello service-signed AI agent receipts". **Colisión semántica** |
| lacre | ocupado | `lacre` 0.1.0 (2026-12-08): formato de token firmado o sellado |
| fianza | **libre** | `TechnicallyKiller/Fianza` 2★ |
| portero | **libre** | `ctresb/portero` 58★ |
| umbral | ocupado | `umbral` 0.3.0 (NuCypher, proxy re-encryption); GitHub `nucypher/pyUmbral` 296★ |
| zaguan | ocupado | `zaguan` 3.2.2 (2026-01-06) |

**Notas sobre la tabla:**
- Un 404 en PyPI no garantiza que puedas registrar el nombre: PyPI rechaza nombres prohibidos o demasiado parecidos a otros `[NV por nombre]`.
- Libres en ambos lados y sin colisión: **salvoconducto, fehaciente, atestigua, permisor, exhorto, venia** (esta con ruido de Magento).
- Por el tema (permiso firmado que deja pasar), **salvoconducto** y **venia** son los que más dicen; **atestigua** encaja con la bitácora.

---

## 7. Recomendación de arquitectura de enforcement

Seis capas. Cada una dice qué garantiza y qué no. La regla de fondo: **ninguna capa que el usuario o el agente puedan apagar desde Claude Code es la que da la garantía**. La garantía vive en el binario y en el kernel.

| # | Capa | Qué garantiza | Qué NO garantiza |
|---|---|---|---|
| **0** | **Prueba de control + autorización firmada.** El token TXT o `/.well-known/` está atado al `auth_id`. La CLI valida el documento, la vigencia, la ventana y las técnicas, y vuelve a comprobar el token antes de cada corrida | El ancla que el agente **no puede fabricar**: no controla el DNS ni la web del cliente. Sin ella no se llenan los sets de §1.a | Que quien firmó tenga facultad (eso es legal: la plantilla y el abogado). Activos de terceros dentro del "alcance" (eso lo resuelve la regla de proveedor) |
| **1** | **Guardián en la CLI (Python).** Es el único que convierte la autorización en un **plan de ejecución**: hosts, IP fijadas (resolución con dnspython + filtro `ipaddress`), puertos, técnicas, ritmo y ventana. Se niega antes de lanzar nada. Todo lo que la CLI hace directo usa el `NetworkBackend` con IP fijada + `sni_hostname` y `follow_redirects=False` | Decisiones correctas y auditables. Bloqueos registrados. El vencimiento a mitad de corrida se detecta con un temporizador que revoca | No ve lo que un proceso arbitrario haga por fuera de la CLI |
| **2** | **Compuerta de red** (contenedor `compuerta` con `NET_ADMIN`; herramientas en `--network container:compuerta` con `--cap-drop ALL`). Lleva nftables `policy drop` + set de IP:puerto del plan + resolvedor propio que solo responde el alcance + proxy mitmproxy (addon) para HTTP(S) | **El kernel** impide cualquier conexión fuera del set, sin importar cómo se arme la URL (IP literal, base64, `python -c`, redirección). No hay DNS externo: ni rebinding ni túnel. El interruptor de vencimiento lo aplica el kernel. En el proxy: control de `Host`/SNI por petición (IP compartida y CDN), redirecciones fuera del alcance anotadas, evidencia completa en modo MITM | Ataques del propio operador desde el host (es su máquina). Un vhost ajeno en una IP compartida para tráfico **no HTTP**: prohíbe el escaneo de puertos en IP compartidas o de CDN (naabu `-exclude-cdn` y regla del plan). El host sigue alcanzable por la IP del gateway de la red: no expongas servicios ahí |
| **3** | **Bitácora encadenada** (JSONL + SHA-256 + checkpoints Ed25519 + RFC 3161 en dos TSA + `head_hash` enviado al cliente). La escribe la CLI y la **alimenta la compuerta** (log de nftables y del proxy), no el agente | Integridad y orden detectables. La hora la atestigua un tercero. Cumple los ejes del art. 11 de la Ley 527 y el art. 4 del Decreto 2364; con la cláusula del art. 7 hay presunción pactada | Que el operador no haya montado una compuerta paralela por fuera: lo que pasó fuera de la herramienta no queda en la bitácora. No es firma digital certificada (art. 28) |
| **4** | **Claude Code: sandbox + hook del plugin** (defensa en profundidad del lado del agente). La CLI (`doctor`) **exige** antes de abrir la compuerta: `sandbox.enabled`, `failIfUnavailable`, `allowUnsandboxedCommands:false`, `allowedDomains` limitado a las fuentes pasivas, bubblewrap operativo (AppArmor en Ubuntu) y sin `docker.sock` en `allowUnixSockets`. La CLI se registra como único `excludedCommands` (`auditoria run *`) y vive fuera del working dir (`uv tool install`), así el agente no puede editarla. El hook `PreToolUse` niega Bash/WebFetch que mencionen hosts o IP del alcance por fuera de la CLI | Frena al agente que intente "saltarse" la CLI con `curl` o `python` desde el Bash del host, y deja rastro. El "deny" del hook vale en todos los modos | **Lo controla el usuario**: puede poner `disableAllHooks`, deshabilitar el plugin o no activar el sandbox. Un plugin no puede imponerlo; solo los managed settings. El proxy del sandbox decide por hostname sin inspeccionar TLS (riesgo de domain fronting). Por eso esta capa **nunca** es la garantía |
| **5** | **Producto y comunidad:** README con la batería adversarial publicada (cada caso de borde del brief, con su capa responsable), advertencia ética y licencia OSI | Que la compuerta sea verificable por terceros | **Un fork puede quitar las capas 0 a 3.** El diseño no puede impedirlo. Lo que sí mitiga: la bitácora firmada y el token atado al `auth_id` hacen que una auditoría hecha sin compuerta **no produzca el paquete de evidencia** que le da valor legal al consultor honesto |

**Orden de construcción sugerido para el MVP:**
1. Capa 0 + capa 1 (sin herramientas activas).
2. Capa 3 (la bitácora desde el día 1, incluidos los bloqueos).
3. Capa 2 con una sola herramienta (httpx de PD) contra Juice Shop local.
4. Batería adversarial de la compuerta.
5. El resto de herramientas como imágenes por digest.
6. La capa 4 y su `doctor`.

## Pendientes `[NV]` relevantes

1. Probar en el laboratorio dos cosas: reescribir `data.server.address` en `server_connect` de mitmproxy para fijar la IP, y `--cap-add NET_ADMIN` + nftables dentro del netns compartido en **Docker rootless** de esta máquina.
2. Docker `--internal` en modo rootless (la doc no lo cubre).
3. Términos del TSA de DigiCert (la URL de su KB dio 404). Lista de entidades de certificación acreditadas por ONAC que vendan estampado cronológico, y su precio.
4. Nombre exacto del flag de Schemathesis v4 para filtrar métodos (`--include-method`).
5. Que `page.pdf()` siga siendo solo Chromium en la doc actual de Playwright.
6. Si verificar un secreto hallado (TruffleHog) contra la API del proveedor encaja en el art. 269A de la Ley 1273: que lo valide un abogado; por defecto, sin verificación.
7. Librería Python para JCS (RFC 8785) y su licencia.
