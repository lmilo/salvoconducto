# Proveedores, fuentes pasivas y divulgación: investigación (2026-12-10)

Este documento alimenta el guardián de alcance y la lista cerrada de fuentes del proyecto (ver `../BRIEF.md`). Todo se sacó de documentación pública el 2026-12-10. No se hizo ninguna petición a objetivos ni a APIs de terceros.

**Convenciones**
- **[NV]**: no verificado en fuente oficial. Puede venir de un buscador, de un foro o de un tercero, o la página no cargó.
- **[inferencia]**: conclusión propia que ninguna fuente dice textualmente.
- Las citas en inglés son textuales de la fuente.

---

## Parte A. Políticas de pruebas de penetración por proveedor

### A.0 Resumen para la regla de exclusión

| Proveedor | ¿Puede probar el cliente lo suyo? | Aviso o aprobación previa | Acción por defecto de la herramienta |
|---|---|---|---|
| AWS | Sí, en servicios listados | No para los listados. Sí para S3 y lo no listado, C2, red team, phishing simulado y DDoS | Permitir L7 en servicios listados. Bloquear S3 y lo no listado hasta tener aprobación |
| Google Cloud / Firebase | Sí, en proyectos propios | No | Permitir L7 |
| Azure | Sí | No (desde 2017) | Permitir según RoE |
| Microsoft 365 | Solo tu propio tenant (RoE) | Ambiguo [NV] | Solo auditar DNS y configuración del dominio |
| Google Workspace | El AUP prohíbe probar los Servicios | — | Solo auditar DNS y configuración del dominio |
| Salesforce | Sí | No (desde 2023-01-31). Subcontratar a un tercero exige aprobación escrita de SFDC | Bloquear hasta tener la aprobación escrita a favor del consultor. Pruebas automatizadas solo vie 21:00 – dom 23:59 PST |
| Cloudflare | Sí, tu zona | No (DDoS simulado: guía aparte) | Permitir L7 con límite de tasa; excluir `/cdn-cgi/` |
| Akamai | Solo con permiso escrito | Sí, permiso escrito de Akamai | Bloquear tráfico al edge hasta tener el permiso |
| Fastly | Sí, con ticket | Sí: ticket 2 días hábiles antes, y esperar el «sí» | Bloquear hasta tener el ticket aprobado |
| Vercel | Pro y Enterprise sí; Hobby no | No para pruebas no volumétricas; volumétricas solo Enterprise con aviso | Permitir L7 si el plan es Pro o Enterprise (declarado por el cliente) |
| Netlify | Solo con permiso expreso (en la práctica, Enterprise) | Sí | Bloquear hasta tener el permiso |
| Render | Sí | No | Permitir L7 |
| Heroku | Sí, bajo volumen | No | Permitir L7 de bajo volumen |
| DigitalOcean | Sí, sin afectar a otros | No | Permitir sobre recursos propios; nunca sobre la infraestructura de DO |
| Supabase | Sí, en servicios listados | No | Permitir L7 sobre `<ref>.supabase.co`; sin escaneo de puertos |
| WordPress VIP | Sí | Sí: ticket a VIP y aprobación | Bloquear hasta tener la aprobación |
| WordPress.com | Tácito («free to test») | No | Permitir L7 con mucha cautela |
| Shopify, Wix, Squarespace, GitHub Pages | No hay permiso publicado | — | Excluir la prueba activa; solo pasivo |
| Hostinger y hosting compartido (cPanel) | No hay permiso explícito; el AUP prohíbe escanear | — | Excluir la prueba activa salvo permiso escrito del hosting |

**Reglas transversales** (salen de todas las políticas leídas):
1. **Ningún proveedor permite DoS, flooding ni estrés sin coordinación**, ni siquiera sobre tus propios recursos. El DDoS simulado solo se hace con partners aprobados (AWS, Azure) o sobre propiedades propias no compartidas (Cloudflare).
2. **Nunca se toca la infraestructura del proveedor ni a otros tenants.**
3. **Nunca hay ingeniería social a empleados del proveedor** (Azure y GitHub lo dicen explícito; en los demás va implícito en «infraestructura del proveedor») [inferencia].
4. **Quien autoriza es el dueño de la cuenta.** Ningún proveedor deja que el cliente autorice sobre su infraestructura ni sobre otros tenants.
5. **Si hay varias capas (CDN + PaaS), gana la política más restrictiva** [inferencia]. Ejemplo: Fastly delante de Heroku obliga a abrir el ticket de Fastly.

### A.1 Nubes grandes y CDN

#### AWS (incluye CloudFront, S3 y ELB)

| Campo | Valor | Fuente |
|---|---|---|
| Política | Penetration Testing | https://aws.amazon.com/security/penetration-testing/ |
| Aviso | No para los servicios listados. **Sí** para: C2, red/blue/purple team, phishing simulado, malware e iPerf (Simulated Events form, 2 semanas antes); y servicios no listados (Support o account rep) | ídem |
| Permitido sin aprobación | EC2, WAF, NAT GW, **ELB**, RDS, **CloudFront**, Aurora, API Gateway, AppSync, Lambda y Lambda@Edge, Lightsail, Elastic Beanstalk, ECS, Fargate, OpenSearch, FSx, Transit GW, Bedrock AgentCore, Global Accelerator | ídem |
| **S3** | **No está en la lista** → la prueba activa sobre S3 requiere tramitarse con AWS | ídem |
| Prohibido | DoS y DDoS (también simulados). Port, protocol y request flooding (incluye login y API). Route 53: zone walking, DNS hijacking y pharming. Bucket takeover y subdomain takeover. Pentest saliente desde API Gateway o AgentCore | ídem |
| DDoS simulado | Solo con partners aprobados, objetivo con Shield Advanced, topes de tráfico y 14 días de anticipación | https://aws.amazon.com/security/ddos-simulation-testing/ |
| Quién autoriza | El cliente dueño de la cuenta. Puede contratar terceros, pero responde por ellos | política |

#### Google Cloud (y Firebase)

| Campo | Valor | Fuente |
|---|---|---|
| Política | Cloud Security FAQ: «you are not required to contact us» | https://support.google.com/cloud/answer/6262505 |
| Condiciones | Cumplir el AUP y los ToS; afectar solo a tus proyectos. Los hallazgos de la plataforma van por el VRP | ídem |
| Prohibido | Afectar a otros clientes. DoS y demás según el AUP (no leído completo [NV]) | https://cloud.google.com/terms/aup |
| Terceros contratados | La página no los menciona [NV] | — |

#### Azure (Microsoft Security Testing Rules of Engagement)

| Campo | Valor | Fuente |
|---|---|---|
| Política | RoE de MSRC; resumen en Learn (actualizado 2026-07-24) | https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement · https://learn.microsoft.com/en-us/azure/security/fundamentals/pen-testing |
| Aviso | No hace falta desde 2017; basta cumplir las RoE | ídem |
| Permitido | Tus VMs, App Service y Functions. OWASP Top 10, DAST, fuzzing y escaneo de puertos a tus endpoints. Tenants de prueba (idealmente con «MSOBB» en el nombre). Conditional Access e Intune MAM. Intentar salir del contenedor, deteniéndote al lograrlo | RoE |
| Prohibido | DoS de cualquier tipo, también simulado. El DDoS solo con partners aprobados. Fuzzing o pruebas con tráfico excesivo. Tenants y datos ajenos. Usar credenciales ajenas, también las filtradas. **Phishing o ingeniería social a empleados de Microsoft**. Post-explotación: movimiento lateral, pivoting, volcado de secretos | RoE |
| Quién autoriza | El dueño del recurso. Un tercero solo con su autorización escrita explícita | RoE |

#### Microsoft 365 (correo del cliente)

| Campo | Valor | Fuente |
|---|---|---|
| Política | Las mismas RoE de MSRC: cubren «all products, services, and infrastructure owned or managed by Microsoft» | RoE |
| Matiz | Según Learn, quitar la pre-aprobación «applies only to Microsoft Azure and doesn't apply to any other Microsoft Cloud Service». Las RoE no piden aviso para nada. **Contradicción sin resolver [NV]** | https://learn.microsoft.com/en-us/azure/security/fundamentals/pen-testing |
| Recomendación | Auditar solo la configuración del dominio del cliente: MX, SPF, DKIM, DMARC, MTA-STS, y Conditional Access si el cliente da acceso de lectura. Nada de spraying contra login.microsoftonline.com [inferencia] | — |

#### Google Workspace (correo del cliente)

| Campo | Valor | Fuente |
|---|---|---|
| Política | No hay política de pentest específica [NV]. El AUP prohíbe «realizar pruebas o procesos de ingeniería inversa con los Servicios para detectar limitaciones y vulnerabilidades», salvo que el Acuerdo lo permita (modificado 2025-10-13) | https://workspace.google.com/terms/use_policy.html |
| Recomendación | Solo auditar el DNS y la configuración del dominio. La plataforma de Google solo se prueba por su VRP | — |

#### Salesforce

| Campo | Valor | Fuente |
|---|---|---|
| Política | «no longer required to obtain prior approval» (vigente desde 2023-01-31; artículo del 2026-06-05). Para coordinar, se escribe al AE o al CSM | https://help.salesforce.com/s/articleView?id=000394469&language=en_US&type=1 |
| Security Assessment Agreement | Subcontratar requiere **aprobación escrita previa de SFDC** (§2(c)); el cliente responde por el tercero | https://help.salesforce.com/s/articleView?id=000392845&language=en_US&type=1 |
| Permitido | Evaluación web de los servicios contratados y pruebas de red no intrusivas a las URLs de tu cuenta. Servicios excluidos en el PDF | https://www.salesforce.com/content/dam/web/en_us/www/documents/legal/misc/usla-excluded-services.pdf |
| Prohibido | DoS, IPs de SFDC, cuentas ajenas, escalar o moverse lateralmente tras un RCE, EICAR o malware, ventanas de mantenimiento | artículo |
| Ventana | Pruebas automatizadas **solo vie 21:00 – dom 23:59 PST** | artículo |
| Ingeniería social | No se menciona [NV] | — |

#### Cloudflare

| Campo | Valor | Fuente |
|---|---|---|
| Política | «Scans and penetration testing» (dateModified 2026-04-20). **Es una política propia, distinta del bug bounty** | https://developers.cloudflare.com/fundamentals/reference/scans-penetration/ |
| Aviso | No para escaneos ni pentest. El DoS va por la guía de DDoS simulado | ídem · https://developers.cloudflare.com/ddos-protection/reference/simulate-ddos-attack/ |
| Permitido | «customer-owned IPs, Cloudflare's designated public IPs, and the customer's registered DNS entries». Escaneos con límite de tasa. Se recomienda crear reglas de rate limiting y excluir `/cdn-cgi/` | ídem (verificado directamente) |
| Prohibido | `*.cloudflare.com` y demás activos de Cloudflare, salvo por el Public Bug Bounty. El DDoS simulado solo contra propiedades propias, no compartidas y dadas de alta en una cuenta a tu nombre | ídem |
| Terceros | La página no los menciona [NV] | — |

#### Akamai

| Campo | Valor | Fuente |
|---|---|---|
| Política | No hay una política pública de pentest para clientes. El AUP (V7, vigente desde 2026-08-01) prohíbe «penetration testing… without the prior written permission of Akamai» | https://www.akamai.com/site/en/documents/corporate/acceptable-use-policy.pdf |
| Consecuencia | Probar a través del edge exige permiso escrito, que se pide por el account rep [inferencia]. Probar directo el origen del cliente (si es suyo) no pasa por Akamai [inferencia] | — |
| Bug bounty | Solo por invitación (HackerOne) [NV] | https://www.akamai.com/.well-known/security.txt |

#### Fastly

| Campo | Valor | Fuente |
|---|---|---|
| Política | «Security testing your service behind Fastly» (2025-01-06) | https://docs.fastly.com/products/security-testing-your-service-behind-fastly |
| Aviso | Ticket a soporte **al menos 2 días hábiles antes**, con: service IDs, IPs de origen de la prueba, fecha y horario con zona horaria, contacto del tester (teléfono y correo) y si la prueba subirá mucho el tráfico. «Do not begin testing until after Fastly has responded affirmatively» | ídem (verificado directamente) |
| Prohibido | Afectar la integridad o el rendimiento de Fastly, otros clientes y recursos de Fastly. Ignorar las comunicaciones de Fastly durante la prueba | ídem |
| Terceros | Deben aparecer en el ticket. Un cambio de alcance o de horario exige actualizar el ticket | ídem |

**Probar un sitio detrás de un CDN:** ningún CDN dice textualmente «prueba solo el origen». El tráfico que pasa por el edge está sujeto a la política del CDN: libre en Cloudflare, con ticket en Fastly, con permiso escrito en Akamai. El tráfico directo al origen se rige por la política de donde viva ese origen [inferencia].

### A.2 PaaS, hosting y constructores de sitios

| Proveedor | Política (URL, fecha) | Aviso | Permitido | Prohibido | Autoriza |
|---|---|---|---|---|---|
| **Vercel** | https://vercel.com/kb/guide/penetration-testing-on-vercel (2026-07-30) | No para pruebas no volumétricas. Volumétricas solo Enterprise, avisando al CSM o AE | Pro y Enterprise; recomienda poner tus IPs en Bypass del WAF; los costos los paga el cliente | **Hobby: «not permitted»**. «must not target the underlying hosting infrastructure and platform». Afectar a proveedores aguas abajo sin su consentimiento | Dueño del proyecto Pro o Enterprise |
| **Netlify** | «Customer Penetration Testing Policy»: solo bajo pedido https://www.netlify.com/trust-center.md [NV en texto] | Sí: «express permission», que según el staff solo se da a Enterprise y por Ventas (foro, 2022) https://answers.netlify.com/t/request-for-a-penetration-test/69595 [NV] | Solo con permiso | Escanear sin permiso viola los ToS | Enterprise con permiso |
| **Render** | https://render.com/docs/penetration-testing | No: «without prior approval from Render» | Tus servicios | Infraestructura central y APIs de Render; otros usuarios; cualquier DoS «including customer environments» | Dueño del servicio |
| **Heroku** | https://devcenter.heroku.com/articles/pentest-instructions (2021-08-31) | No: «does not require authorization» | Pruebas estándar | Deben ser «low volume and not appear to be denial-of-service attacks»; la carga va por https://devcenter.heroku.com/articles/load-testing-guidelines | Dueño de la app |
| **DigitalOcean** | https://www.digitalocean.com/trust/faq · AUP 2026-03-20 https://www.digitalocean.com/legal/acceptable-use-policy | No | Tus servicios, siempre que la prueba «does not negatively impact others on the platform / your hypervisor» | Sistemas y redes de DO sin consentimiento escrito; DoS | Dueño de la cuenta |
| **Supabase** | https://supabase.com/docs/guides/security/security-testing | No, para Auth, Database, Edge Functions, Storage y Realtime en `https://<ref>.supabase.co/*` y `db.<ref>.supabase.co` | Esos servicios | DoS y DDoS, cross-tenant, flooding. **Conflicto:** el AUP §3.1 prohíbe «port scanning» fuera del VDP https://supabase.com/docs/company/aup. Hay que reportar las vulnerabilidades del producto en 24 h | Dueño del proyecto |
| **Firebase Hosting** | La de Google Cloud (arriba) | No | Proyectos propios | Igual que GCP | Dueño del proyecto |
| **WordPress VIP** | https://docs.wpvip.com/security/penetration-testing/ (2025-08-20) | **Sí**: ticket a VIP Support con objetivos y metodología; VIP «validate and approve» | Solo los dominios mapeados a tus entornos | DoS y simulaciones de DoS; infraestructura de VIP; afectar a otros clientes | Cliente VIP |
| **WordPress.com** | https://wordpress.com/support/security/ | No | «You are free to test whatever you wish», pero tu IP puede quedar bloqueada; no hay whitelisting | No detallado [NV] | Dueño del sitio |
| **Shopify** | No hay política para comerciantes. Bug bounty: https://www.shopify.com/bugbounty/faq · ToS 2026-10-20 https://www.shopify.com/legal/terms | — | El bug bounty solo acepta tiendas de prueba propias | «Testing against live merchants is prohibited» [NV directo]. ToS §1.8 (ingeniería inversa) y §1.9 («robot, spider, scraper or other automated means») | — |
| **Wix** | No hay política. https://support.wix.com/en/article/third-party-security-and-vulnerability-scanning-tools (2026-02-13) solo remite a `security-report@wix.com` | — | — | Cláusulas de los ToS no leídas [NV] | — |
| **Squarespace** | AUP §1.1 https://www.squarespace.com/acceptable-use-policy · VDP https://www.squarespace.com/vulnerability-reporting | — | Nada | «Don't probe, scan or test the vulnerability of any system or network». El VDP excluye los sitios «not owned by the researcher» y dice «Do not DoS» | — |
| **GitHub Pages** | No hay política de pentest para Pages. Reglas del bounty https://bounty.github.com/rules · AUP https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies | — | Sobre tu sitio Pages no dice nada [NV] | «Do not impact other users»; ingeniería social; escáneres con tráfico excesivo; «excessive automated bulk activity» | — |
| **Hostinger** | Divulgación: https://www.hostinger.com/legal/responsible-disclosure-policy (2026-07-13) · ToS 2026-09-29 https://www.hostinger.com/legal/universal-terms-of-service-agreement | — | No hay permiso explícito para que el cliente pruebe | «hacking or cracking», DDoS, «bypass or interfere with any security-related features». El programa excluye «individual clients infrastructure or VPS» | — |
| **Hosting compartido (cPanel)** | cPanel es software y no tiene política de pentest [NV]; manda el AUP de cada host. Bluehost (2025-09-05): https://bluehost.com/terms/acceptable-use-policy · GoDaddy: https://www.godaddy.com/help/statement-of-support-website-security-40106 · Namecheap: 403 [NV] | — | Nada explícito | Bluehost: «Accessing another network without permission, including to probe or scan for vulnerabilities», DoS, «Interfering with the operation of the Services» | — |

**El problema de la IP compartida.** En hosting compartido, cientos de sitios responden desde la misma IP; el sitio se elige por la cabecera `Host` o por SNI. Un escaneo de puertos, de red o de TLS hacia esa IP toca a terceros y a la infraestructura del host. Eso es justo lo que prohíben Bluehost («another network…») y DigitalOcean («negatively impact others»). Lo mismo pasa con las IPs anycast de Shopify (`23.227.38.65`), Squarespace, GitHub Pages, Firebase y Vercel.

**Regla:** si la IP pertenece a un proveedor o a un host compartido, el guardián **prohíbe todo lo que trabaje a nivel de IP** (escaneo de puertos, barridos, TLS por IP). Solo permite pruebas HTTP de capa 7 dirigidas al `Host` autorizado, con límite de tasa, y solo si la política del proveedor lo deja.

### A.3 Detección: dónde vive cada activo

Orden recomendado: **cadena de CNAME → A/AAAA contra los rangos publicados → NS → MX → cabeceras de la única GET**. Las cabeceras son la señal más débil: Vercel advierte que un proxy como Cloudflare puede reescribirlas (https://vercel.com/docs/headers/response-headers).

| Proveedor | CNAME o hostname | IP de apex o rangos publicados | Cabeceras | NS / MX |
|---|---|---|---|---|
| AWS CloudFront | `*.cloudfront.net` | https://ip-ranges.amazonaws.com/ip-ranges.json (doc: https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html) | `Via: 1.1 xxx.cloudfront.net (CloudFront)`; `X-Amz-Cf-Id`, `X-Amz-Cf-Pop`, `X-Cache` [NV en respuesta] | NS `*.awsdns-*` [NV] |
| AWS S3 | `<bucket>.s3.<region>.amazonaws.com`, legado `<bucket>.s3.amazonaws.com` | ídem (servicio `S3`) | `server: AmazonS3` [NV] | — |
| AWS ELB | `<name>-<id>.<region>.elb.amazonaws.com` | ídem (servicio `EC2`) | — | — |
| Google Cloud | — | https://www.gstatic.com/ipranges/cloud.json · goog.json (https://knowledge.workspace.google.com/admin/security/obtain-google-ip-address-ranges) | [NV] | NS `ns-cloud-*.googledomains.com` (https://docs.cloud.google.com/dns/docs/update-name-servers) |
| Firebase | `*.web.app`, `*.firebaseapp.com` [NV] | A `199.36.158.100` (https://firebase.google.com/docs/hosting/custom-domain) | — | — |
| Azure | `*.azurewebsites.net`, `*.azureedge.net`, `*.trafficmanager.net` [NV] | Service Tags (JSON semanal): https://www.microsoft.com/download/details.aspx?id=56519 (doc: https://learn.microsoft.com/en-us/azure/virtual-network/service-tags-overview) | `x-ms-*` [NV] | NS `ns1-NN.azure-dns.com/.net/.org/.info` (https://learn.microsoft.com/en-us/azure/dns/dns-delegate-domain-azure-dns) |
| Microsoft 365 | `autodiscover.outlook.com` | — | — | MX `<token>.mail.protection.outlook.com`; SPF `include:spf.protection.outlook.com`; DKIM `selector1/selector2._domainkey` → `*.dkim.mail.microsoft` (https://learn.microsoft.com/en-us/microsoft-365/enterprise/external-domain-name-system-records · https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure) |
| Google Workspace | — | goog.json | — | MX `smtp.google.com` (actual) o `aspmx.l.google.com` (legado); SPF `include:_spf.google.com`; DKIM `google._domainkey` por defecto (https://support.google.com/a/answer/174124) |
| Cloudflare | `<host>.cdn.cloudflare.net` (partial setup: https://developers.cloudflare.com/dns/zone-setups/partial-setup/) | https://www.cloudflare.com/ips-v4/ · https://www.cloudflare.com/ips-v6/ | `cf-ray`, `cf-cache-status` (https://developers.cloudflare.com/fundamentals/reference/http-headers/); `server: cloudflare` [NV] | NS `<nombre>.ns.cloudflare.com` (https://developers.cloudflare.com/dns/nameservers/) |
| Akamai | `*.edgesuite.net`, `*.edgekey.net`, `*.akamaized.net` (https://techdocs.akamai.com/edge-hostnames/docs/edge-hn-terminology); `*.akamaiedge.net` [NV] | No publica las IPs del edge [NV]. Solo publica las CIDR de edge→origen: https://techdocs.akamai.com/origin-ip-acl/docs/update-your-origin-server | `server: AkamaiGHost` [NV] | NS `*.akam.net` [NV] |
| Fastly | `*.sni.global.fastly.net`, `dualstack.*`, `nonssl.global.fastly.net`; `*.global.ssl.fastly.net` [NV] | https://api.fastly.com/public-ip-list (doc: https://www.fastly.com/documentation/reference/api/utils/public-ip-list/) | `X-Served-By: cache-…` (https://www.fastly.com/documentation/reference/http/http-headers/X-Served-By/); `X-Cache`, `Via` [NV] | — |
| Vercel | `*.vercel-dns-0NN.com` (por proyecto), `cname.vercel-dns-0.com` (comodines), `cname.vercel-dns.com` (legado [NV]); `*.vercel.app` | A `76.76.21.21` o `216.198.79.1` (https://vercel.com/docs/domains/troubleshooting) | `server: Vercel`, `x-vercel-id`, `x-vercel-cache` (https://vercel.com/docs/headers/response-headers) | NS `ns1/ns2.vercel-dns.com` (https://vercel.com/docs/domains/working-with-domains/add-a-domain) |
| Netlify | `<site>.netlify.app`, `apex-loadbalancer.netlify.com` | A `75.2.60.5` (https://docs.netlify.com/domains-https/custom-domains/configure-external-dns/) | `x-nf-request-id` (foro) [NV]; `server: Netlify` [NV] | NS `dns[1-4].p0X.nsone.net` (https://docs.netlify.com/manage/domains/configure-domains/netlify-name-servers/) |
| Render | `*.onrender.com` | A `216.24.57.1` (https://render.com/docs/configure-other-dns) | `rndr-id` [NV] | — |
| Heroku | `*.herokudns.com`, `*.herokuapp.com`, `*.herokuspace.com` | Sin A fija; el apex va por ALIAS (https://devcenter.heroku.com/articles/custom-domains) | `Via: 1.1 vegur` (router antiguo), `1.1/2.0 heroku-router` (Router 2.0) (https://www.heroku.com/blog/tips-tricks-router-2dot0-migration) | — |
| DigitalOcean | `*.ondigitalocean.app` | CSV https://digitalocean.com/geo/google.csv (citado en https://docs.digitalocean.com/platform/) | — | NS `ns1/2/3.digitalocean.com` (https://docs.digitalocean.com/products/app-platform/how-to/manage-domains/) |
| Supabase | `<ref>.supabase.co` (los dominios propios van solo por CNAME: https://supabase.com/docs/guides/platform/custom-domains) | — | — | — |
| WordPress VIP | `*.go-vip.net`, `*.go-vip.co` (https://docs.wpvip.com/domains/convenience-domains/) | [NV] | — | — |
| WordPress.com | — | `192.0.78.x` [NV] | — | NS `ns1/2/3.wordpress.com` (https://wordpress.com/support/domains/connect-existing-domain/) |
| Shopify | `shops.myshopify.com` | A `23.227.38.65`, compartida (https://help.shopify.com/en/manual/domains/add-a-domain/connecting-domains/connect-domain-manual) | `x-shopid`, `x-shopify-stage` [NV] | — |
| Wix | `pointing.wixdns.net` | A `185.230.63.171` (https://support.wix.com/en/article/dns-records-needed-to-connect-your-domain-to-wix) | `x-wix-request-id` [NV] | NS `*.wixdns.net` [NV] |
| Squarespace | `ext-cust.squarespace.com`, `verify.squarespace.com` | A `198.185.159.144/145`, `198.49.23.144/145` (https://support.squarespace.com/hc/en-us/articles/205812378) | `server: Squarespace` [NV] | — |
| GitHub Pages | `<user>.github.io` | A `185.199.108-111.153`; AAAA `2606:50c0:8000-8003::153` (https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site); `api.github.com/meta`, clave `pages` [NV] | `x-github-request-id`, `server: GitHub.com` [NV] | — |
| Hostinger | — | — | — | NS `ns1/ns2.dns-parking.com` (https://support.hostinger.com/articles/1583247-where-can-i-find-nameservers) |
| cPanel compartido | — | Varias A compartidas por IP; se puede inferir por PTR genérico del host [inferencia] | `server: Apache`/`LiteSpeed` (no concluyente) | NS del hosting (`ns1.bluehost.com`, etc.) [NV] |

**Límite de la detección:** una IP dentro de los rangos de AWS, GCP, Azure o DO dice qué proveedor es, pero no qué cliente. El guardián no puede deducir propiedad del rango: la propiedad la prueba la compuerta (token TXT o `/.well-known/`) [inferencia].

---

## Parte B. Fuentes pasivas candidatas

### B.1 Fuentes que tocan al objetivo directamente (las tres que propone el brief)

| Fuente | Qué devuelve | ¿Toca al objetivo? | Términos | Nota |
|---|---|---|---|---|
| **security.txt** | `Contact`, `Expires`, `Policy`, `Encryption`, `Preferred-Languages`, `Canonical`, `Acknowledgments`, `Hiring` | **Sí: una GET HTTPS** a `/.well-known/security.txt`. Es tráfico de visitante y el archivo existe para que lo lean investigadores (RFC 9116 §3) | Estándar abierto | El RFC aclara que el archivo **no otorga permiso para probar** (§5.5). Su alcance es por host: no aplica a subdominios (§3.1) https://www.rfc-editor.org/rfc/rfc9116.html |
| **GET a la portada** | Cabeceras (`server`, `via`, `x-served-by`, HSTS, CSP, cookies) y redirecciones | **Sí: una petición**, la misma que hace cualquier visitante | — | Sigue redirecciones solo dentro del mismo dominio registrable. Una redirección a un tercero se registra, pero no se sigue [inferencia] |
| **TLS / certificado** | Cadena, SAN, emisor, vigencia, versión negociada | **Sí: un handshake** en el 443 | — | Nada de enumerar suites ni protocolos: eso es lo que hacen testssl.sh y SSL Labs, y va después de la firma |
| **DNS público** (resolver propio o público) | A/AAAA/CNAME/MX/TXT/CAA/NS/SOA, `_dmarc`, SPF, `_mta-sts`, `_smtp._tls` | **Indirecto**: el resolver consulta los NS autoritativos, que suelen ser del proveedor DNS. Es el mismo tráfico que genera cualquier visitante | Los resolvers públicos tienen AUP propio [NV] | **Fuera antes de la firma:** AXFR, NSEC walking (AWS lo prohíbe en Route 53) y fuerza bruta de subdominios |

**DKIM: ¿probar selectores comunes es adivinar?** Sí: preguntar por nombres que el dueño no publicó es enumerar [inferencia]. Propuesta:
- **Antes de la firma**, solo dos vías:
  - El selector **documentado por el proveedor que indica el MX**: `google._domainkey` para Workspace (https://support.google.com/a/answer/174124) y `selector1/selector2._domainkey` para M365 (https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure). Eso es deducción determinista, no fuerza bruta.
  - El selector `s=` de la cabecera `DKIM-Signature` de un correo que el negocio te haya enviado. Eso no genera tráfico.
- **Después de la firma**: listas de selectores comunes, con límite de tasa.

### B.2 Fuentes de terceros

| Fuente | Qué devuelve | ¿Tráfico al objetivo en tu nombre? | Key / plan gratis | ¿Uso comercial o consultoría? | ¿Exige probar propiedad? | Fuente |
|---|---|---|---|---|---|---|
| **crt.sh** | Certificados de los logs CT (subdominios, emisores) | No | Sin key. ~5 req/min por IP en HTTP; postgres `guest@crt.sh:5432/certwatch` con 5 conexiones (dato de 2023) [NV vigente] | No publica ToS ni política de uso [NV] | No | https://groups.google.com/g/crtsh/c/QXQFoy331pE · https://groups.google.com/g/crtsh/c/niabC5EYW2g |
| **Cert Spotter** (`/v1/issuances`) | Emisiones vigentes, `dns_names`, emisor, revocación | No | Sin key: tope por hora, «personal o evaluación». Small $0 con key: 100 consultas/h por hostname y 10/h por dominio | Sin restricción en las páginas leídas [NV]. Medium $50/mes | No | https://sslmate.com/help/reference/ct_search_api_v1 · https://sslmate.com/pricing/ct_search_api |
| **Shodan API** | Banners, puertos, CVE y hostnames de su escaneo propio | No en search o host lookup. **Sí con `/shodan/scan`** (on-demand) | Key obligatoria; 1 req/s | Membership ($49 pago único) no figura como comercial. **Freelancer ($69/mes) en adelante dice «Commercial Use»**. Exige atribuir a Shodan si lo integras en un producto | No | https://account.shodan.io/billing · https://static.shodan.io/legal/terms.html · https://developer.shodan.io/api |
| **Shodan InternetDB** | Puertos, vulns, CPE y tags por IP (actualización semanal) | No | Sin key | **«Free for non-commercial use»**; el uso comercial exige licencia enterprise | No | https://internetdb.shodan.io/ · https://blog.shodan.io/introducing-the-internetdb-api/ |
| **Censys Platform** | Hosts, servicios y certificados | No | Free: 100 créditos/mes, solo lookup | **Free y Researcher: prohibido el uso comercial, incluso interno.** Starter: solo «internal, first-party», prohibido «for the benefit of any third party» (términos del 2026-10-26). Para consultoría hace falta enterprise [NV] | No | https://censys.com/terms-of-service/ · https://censys.com/self-service-subscription-terms-of-service/ · https://docs.censys.com/docs/platform-credits-free-starter |
| **HaveIBeenPwned** | Brechas por correo; correos filtrados por dominio; stealer logs | No | Key de pago para correo y dominio. Pwned Passwords y el catálogo de brechas son gratis | CC BY 4.0, con atribución. «Core plans don't permit domain search on behalf of third parties»: hace falta **Pro (desde $379/mes, anual)** | **Sí: verificación del dominio por TXT, meta tag o correo; sin ella responde 403** → **después de la firma** | https://haveibeenpwned.com/API/v3 · https://haveibeenpwned.com/Subscription |
| **RDAP / WHOIS** | Registrador, fechas, NS, estado; datos personales redactados | No (consulta al registro o al registrador) | rdap.org redirige al servidor autoritativo; 10 req/10 s | rdap.org no tiene ToS; los registradores suelen prohibir uso masivo [NV]. RDAP es la fuente oficial para gTLD desde 2025-01-28. La Registration Data Policy rige desde 2025-08-21. ccTLD `.co`: política propia [NV] | No | https://about.rdap.org/ · https://www.icann.org/en/announcements/details/icann-update-launching-rdap-sunsetting-whois-27-01-2025-en · https://www.icann.org/en/contracted-parties/consensus-policies/registration-data-policy |
| **Wayback / CDX** | URLs y capturas históricas | **No en CDX.** **Sí con «Save Page Now»**: Archive visita el sitio, así que va prohibido | Sin key; no hay límite oficial publicado; responde 429 con tráfico masivo. La librería `wayback` usa 24 req/min | Uso «non-infringing». La cláusula «noncommercial» de 2014 no se pudo confirmar vigente [NV] | No | https://help.archive.org/help/rights/ · https://blog.archive.org/2014/12/30/update-to-terms-of-use/ · https://wayback.readthedocs.io/en/latest/release-history.html |
| **SecurityTrails** (Recorded Future) | DNS histórico, subdominios, WHOIS histórico | No | API solo con Order Form; plan gratis de 50 consultas/mes [NV] | Free: «strictly limited to Customer's internal, non-commercial security purposes»; prohibido el beneficio de terceros. Professional ~$500/mes [NV] | No | https://www.recordedfuture.com/legal/terms-of-use |
| **VirusTotal** | Reputación de dominio, URL e IP; DNS pasivo | No al consultar un reporte. **Sí, indirecto, si envías o re-escaneas una URL** [NV] | Pública: 500/día, 4/min | La API pública «must not be used in commercial products or services» → hace falta Premium (precio [NV]) | No | https://docs.virustotal.com/reference/public-vs-premium-api |
| **Google Safe Browsing** v4/v5 | Si la URL está en las listas de malware o phishing | No | Gratis con key de Google Cloud [NV] | **Solo no comercial.** Para uso comercial existe **Web Risk API**: 100k lookups/mes gratis, después $0,50 por 1.000 | No | https://developers.google.com/safe-browsing/terms · https://cloud.google.com/web-risk/pricing |
| **MDN HTTP Observatory** | Nota y tests de cabeceras (CSP, HSTS…) | **Sí, activo**: Mozilla hace peticiones HTTP al sitio. **El historial de escaneos es público** | Sin key; 1 escaneo por sitio cada 60 s | Sin ToS propio [NV] | No, pero deja rastro público | https://developer.mozilla.org/en-US/observatory/docs/faq |
| **Qualys SSL Labs API v4** | Evaluación TLS completa | **Sí, activo**: Qualys se conecta al objetivo y en la API v4 manda tu IP en el User-Agent | Registro con correo de organización (no acepta Gmail ni similares) | Solo sitios cuyos «owners have given you permission». **Sin permiso expreso de Qualys no se permite uso comercial, «service bureau» ni publicar resultados**. Las herramientas OSS deben avisar al arrancar | No verifica la propiedad, pero la licencia exige el permiso del dueño | https://www.ssllabs.com/downloads/Qualys_SSL_Labs_Terms_of_Use.pdf · https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md |
| **BuiltWith** | Tecnologías actuales e históricas | Índice propio. Puede hacer un **lookup en vivo** si el dominio no está en su base [NV] | Free API: solo conteos por categoría, 1 req/s | Permite «enhance your product»; prohíbe revender los datos tal cual. Basic $295/mes | No | https://api.builtwith.com/domain-api · https://api.builtwith.com/free-api · https://builtwith.com/plans |
| **Wappalyzer** | Tecnologías por URL | Caché por defecto. **Sí, activo con `live=true`**, que también se activa si no hay registro guardado | Free: 50 lookups/mes, sin API. Business $450/mes | Términos no revisados [NV] | No | https://www.wappalyzer.com/docs/api/v2/lookup/ · https://www.wappalyzer.com/pricing/ |

**Hacen tráfico al objetivo en tu nombre**, y por eso cuentan como activos o indirectos: MDN Observatory, SSL Labs, Wappalyzer con `live` o sin caché, Shodan `scan`, Wayback «Save Page Now» y probablemente BuiltWith en vivo y VirusTotal al enviar una URL [NV].

**Exige probar propiedad:** HIBP (búsqueda por dominio). SSL Labs no la verifica, pero su licencia exige el permiso del dueño.

**Riesgo de licencia para consultoría:** Censys (self-service), SecurityTrails, InternetDB, Safe Browsing, VirusTotal público y SSL Labs prohíben el uso comercial o «for the benefit of any third party». Hay dos salidas: un contrato enterprise, o que la licencia la tenga el cliente. Los términos de Recorded Future dejan compartir resultados con los «Representatives» del licenciatario.

---

## Parte C. security.txt y divulgación coordinada

### C.1 RFC 9116, resumido (https://www.rfc-editor.org/rfc/rfc9116.html)

| Tema | Regla | § |
|---|---|---|
| Ubicación | **MUST** `/.well-known/security.txt`; `/security.txt` se acepta como legado (o como redirección). Si existen los dos, gana `/.well-known/` | 3 |
| Alcance | Por host: no cubre subdominios ni el dominio padre | 3.1 |
| Transporte | HTTPS obligatorio; `text/plain; charset=utf-8` | 3, 4, 5.7 |
| **Contact** (obligatorio) | URI (`mailto:`, `https:`, `tel:`); si hay varios, van en orden de preferencia | 2.5.3 |
| **Expires** (obligatorio, una sola vez) | Fecha y hora; se recomienda que sea a menos de un año. Un archivo vencido no se usa | 2.5.5 |
| Policy | URL de la política de divulgación | 2.5.7 |
| Encryption | URI de la llave; la llave no va dentro del archivo | 2.5.4 |
| Preferred-Languages | Etiquetas separadas por coma, sin orden de prioridad; si falta, se asume inglés | 2.5.8 |
| Canonical | Si la URI de donde lo bajaste no figura aquí, el archivo **SHOULD NOT be trusted** | 2.5.2 |
| Otros | Acknowledgments, Hiring. Firma OpenPGP cleartext recomendada | 2.5.1, 2.5.6, 2.3 |
| Seguridad | Puede estar comprometido: verifica la firma y las redirecciones. Rechaza archivos de más de 32 KB, campos de más de 2.048 caracteres o más de 1.000 líneas | 5.1–5.4 |
| **Permiso** | **Que exista o no el archivo no otorga ni niega permiso para probar** | 5.5 |

**Para el parser:** ignora los campos desconocidos (§2.4). Si `Expires` ya pasó, marca el contacto como «posiblemente obsoleto». Valida `Canonical`. No sigas una redirección a otro dominio sin registrarla.

### C.2 Referencias de divulgación coordinada

| Referencia | Qué aporta | URL |
|---|---|---|
| **ISO/IEC 29147:2018** | Va dirigida al fabricante: cómo recibir reportes y publicar la remediación, con políticas de ejemplo en el anexo A. El manejo interno está en ISO/IEC 30111. Revisada y confirmada en 2024. Texto de pago | https://www.iso.org/standard/72311.html |
| **CISA CVD** | Pasos: envío por VINCE-NT, triage, coordinación con el fabricante, CVE, aviso y KEV. **Si el fabricante no responde, CISA puede publicar «as early as» 45 días después del primer intento de contacto.** Contacto: cvd@cisa.dhs.gov | https://www.cisa.gov/coordinated-vulnerability-disclosure-process |
| CERT/CC | Intermediario para reportes; migró a VINCE-NT (fecha anunciada 2026-09-17 [NV]) | https://kb.cert.org/vuls/report/ |
| **disclose.io** | Plantillas CC0 (`dioterms`): Core Terms y Simple Safe Harbor. El safe harbor contiene: (1) autorización frente a leyes anti-hacking; (2) autorización frente a leyes anti-elusión; (3) renuncia limitada a ToS y AUP; (4) investigación lícita, útil y de buena fe; (5) si un tercero demanda, la organización declara que cumpliste; (6) ante la duda, consulta por el canal oficial; **(7) solo cubre reclamos que controla la organización y no obliga a terceros** | https://disclose.io/framework/terms/safe-harbor/ · https://github.com/disclose/dioterms |
| OWASP Vulnerability Disclosure Cheat Sheet | Guía para el investigador; la más concreta | https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html |

**Lo que importa para el diseño:** el punto (7) de disclose.io es el mismo problema de la Parte A. Aunque la autorización del cliente incluya una cláusula de safe harbor, esa cláusula **no te cubre frente al proveedor**. Por eso la exclusión por proveedor tiene que vivir en el guardián y no solo en el contrato.

**Colombia:**
- **Ley 1273 de 2009, art. 269A (acceso abusivo):** castiga a quien, «sin autorización o por fuera de lo acordado», acceda a un sistema informático protegido o no con una medida de seguridad. «Por fuera de lo acordado» quiere decir que salirse del alcance firmado también es delito. Fuente: https://normograma.dian.gov.co/dian/compilacion/docs/ley_1273_2009.htm
- **Safe harbor:** Colombia no tiene uno legal para investigadores. Karisma, citando el CONPES 3995 de 2020, dice que el establecimiento de «puertos seguros» sigue pendiente: https://web.karisma.org.co/colcerts-reply-to-our-research-on-disclosure-routes-of-digital-security-vulnerabilities
- **colCERT:** no encontré una política pública de CVD con un procedimiento de reporte [NV]. MinTIC lo describe como el responsable de la respuesta a incidentes.

### C.3 Cómo avisar gratis de algo crítico sin que parezca extorsión

Sale de OWASP, de los análisis de «beg bounty» de Sophos (https://www.sophos.com/en-us/blog/have-a-domain-name-beg-bounty-hunters-may-be-on-their-way) y de CommBank (https://www.commbank.com.au/business/articles/what-is-a-beg-bounty.html). Lo marcado [inferencia] es diseño propio.

**Señales de extorsión que hay que evitar** (según Sophos y OWASP):
- Pedir pago antes de dar los detalles; OWASP dice que eso «may constitute extortion».
- Pedir pago a cambio de silencio, o de no avisar al regulador.
- Poner plazos amenazantes.
- Ir subiendo la cifra.
- Decir «CRITICAL» sin mostrar un camino de ataque ni un impacto concreto.
- Pegar la salida de un escáner con SPF o DMARC «faltante» presentado como vulnerabilidad.

**Pasos concretos:**
1. **Canal** (OWASP): el `Contact` de security.txt → `security@` → el contacto público, **pidiendo el contacto de la persona responsable sin dar detalles** → un CERT nacional o sectorial como intermediario si no hay forma de llegar.
2. **El aviso gratuito va en un mensaje aparte de cualquier oferta comercial** [inferencia]. OWASP pide no mencionar recompensas en el primer contacto. El brief va más lejos: la oferta de auditoría nunca acompaña el aviso de un crítico.
3. **Contenido** (OWASP):
   - activo afectado;
   - qué se observó;
   - evidencia mínima reproducible;
   - impacto en lenguaje llano;
   - referencia general para el arreglo;
   - datos personales tachados.

   Agrega una línea explícita: «este aviso no tiene costo ni condiciones» [inferencia].
4. **Declara el método:** cuál de las fuentes pasivas de la lista cerrada lo mostró, y que no hiciste ninguna prueba activa [inferencia]. Eso protege frente al 269A.
5. **Sin plazos amenazantes.** Si mencionas publicar, que suene neutral (OWASP). Recomendación: la herramienta **no publica nunca**; el consultor no necesita hacerlo [inferencia].
6. **Si no hay respuesta:** uno o dos seguimientos profesionales, después un CERT (colCERT) o la autoridad de datos (SIC [NV]). OWASP lista también la divulgación pública como último recurso; aquí no aplica.
7. **Bitácora:** todo envío queda registrado con fecha, canal y contenido. Es el respaldo si te acusan de extorsión [inferencia].

---

## Cómo codificarlo

### Esquema YAML por proveedor

```yaml
# proveedores/<id>.yaml — una entrada por proveedor
id: fastly
nombre: Fastly
deteccion:
  cname_sufijos: [".sni.global.fastly.net", ".global.fastly.net", ".global.ssl.fastly.net"]
  ip_apex: []                     # A fijas documentadas
  rangos_ip_url: "https://api.fastly.com/public-ip-list"
  rangos_ip_formato: fastly_json  # parser a usar
  cabeceras:                      # señal débil: un proxy puede reescribirlas
    - {nombre: x-served-by, patron: "^cache-"}
  ns_sufijos: []
  mx_sufijos: []
  ip_compartida: true             # prohíbe todo lo que trabaje a nivel de IP
url_politica: "https://docs.fastly.com/products/security-testing-your-service-behind-fastly"
fecha_politica: 2025-01-06
fecha_verificacion: 2026-12-10
requiere_aviso:
  tipo: ticket_aprobado           # ninguno | aviso | ticket_aprobado | permiso_escrito | no_permitido
  antelacion_dias_habiles: 2
  bloquea_hasta_respuesta: true
  evidencia_requerida: ticket_id  # el guardián exige este campo en la autorización
autoriza: dueno_cuenta            # dueno_cuenta | dueno_cuenta_plan:[pro,enterprise] | nadie
permitido:
  - pruebas_l7_servicio_propio
prohibido:
  - dos
  - estres_carga
  - infraestructura_proveedor
  - otros_clientes
  - ingenieria_social_empleados
  - escaneo_nivel_ip
ventana: null                     # ej. salesforce: "FRI 21:00-SUN 23:59 America/Los_Angeles"
nv: [".global.ssl.fastly.net en la doc actual", "cabeceras X-Cache/Via"]
```

**Vocabulario cerrado de técnicas** (el guardián cruza `prohibido[]` contra la técnica de cada acción):
`pasivo`, `http_get_unico`, `tls_handshake`, `dns_consulta`, `dns_enumeracion`, `axfr`, `escaneo_puertos`, `escaneo_nivel_ip`, `pruebas_l7_servicio_propio`, `dast_automatizado`, `fuzzing`, `fuerza_bruta_cuentas`, `dos`, `estres_carga`, `infraestructura_proveedor`, `otros_clientes`, `ingenieria_social_empleados`, `post_explotacion`, `c2`, `subdomain_takeover`.

**Valores para los demás proveedores** (sin repetir `deteccion`, que sale de la tabla A.3):

```yaml
- {id: aws,            requiere_aviso: {tipo: ninguno, excepciones: {s3: permiso_escrito, no_listados: permiso_escrito, c2: ticket_aprobado, red_team: ticket_aprobado, phishing_simulado: ticket_aprobado, dos: ticket_aprobado}}, autoriza: dueno_cuenta, prohibido: [dos, estres_carga, dns_enumeracion, subdomain_takeover, infraestructura_proveedor, otros_clientes], url_politica: "https://aws.amazon.com/security/penetration-testing/"}
- {id: gcp,            requiere_aviso: {tipo: ninguno}, autoriza: dueno_cuenta, prohibido: [dos, infraestructura_proveedor, otros_clientes], url_politica: "https://support.google.com/cloud/answer/6262505"}
- {id: firebase,       hereda: gcp}
- {id: azure,          requiere_aviso: {tipo: ninguno}, autoriza: dueno_cuenta, prohibido: [dos, estres_carga, otros_clientes, ingenieria_social_empleados, post_explotacion, infraestructura_proveedor], url_politica: "https://www.microsoft.com/en-us/msrc/pentest-rules-of-engagement"}
- {id: m365,           requiere_aviso: {tipo: no_permitido}, permitido: [pasivo, dns_consulta], nota: "Solo configuración del dominio; contradicción Learn vs RoE [NV]"}
- {id: google_workspace, requiere_aviso: {tipo: no_permitido}, permitido: [pasivo, dns_consulta], url_politica: "https://workspace.google.com/terms/use_policy.html"}
- {id: salesforce,     requiere_aviso: {tipo: permiso_escrito, motivo: "subcontratación §2(c)"}, ventana: "FRI 21:00-SUN 23:59 America/Los_Angeles", prohibido: [dos, infraestructura_proveedor, otros_clientes, post_explotacion]}
- {id: cloudflare,     requiere_aviso: {tipo: ninguno}, rutas_excluidas: ["/cdn-cgi/"], limite_tasa: obligatorio, prohibido: [dos, infraestructura_proveedor, otros_clientes]}
- {id: akamai,         requiere_aviso: {tipo: permiso_escrito}, prohibido: [dos, infraestructura_proveedor, otros_clientes]}
- {id: vercel,         autoriza: "dueno_cuenta_plan:[pro,enterprise]", requiere_aviso: {tipo: ninguno, excepciones: {estres_carga: aviso_enterprise}}, prohibido: [dos, infraestructura_proveedor, otros_clientes]}
- {id: netlify,        requiere_aviso: {tipo: permiso_escrito}, autoriza: "dueno_cuenta_plan:[enterprise]"}
- {id: render,         requiere_aviso: {tipo: ninguno}, prohibido: [dos, infraestructura_proveedor, otros_clientes]}
- {id: heroku,         requiere_aviso: {tipo: ninguno}, limite_tasa: obligatorio, prohibido: [dos, estres_carga, infraestructura_proveedor]}
- {id: digitalocean,   requiere_aviso: {tipo: ninguno}, prohibido: [dos, infraestructura_proveedor, otros_clientes]}
- {id: supabase,       requiere_aviso: {tipo: ninguno}, prohibido: [dos, escaneo_puertos, otros_clientes, infraestructura_proveedor], obligacion: "reportar vulns del producto en 24 h"}
- {id: wp_vip,         requiere_aviso: {tipo: ticket_aprobado}, prohibido: [dos, infraestructura_proveedor, otros_clientes]}
- {id: wordpress_com,  requiere_aviso: {tipo: ninguno}, limite_tasa: obligatorio, nota: "permiso tácito; IP puede ser bloqueada"}
- {id: shopify,        requiere_aviso: {tipo: no_permitido}, permitido: [pasivo, http_get_unico, tls_handshake, dns_consulta]}
- {id: wix,            hereda_permisos: shopify}
- {id: squarespace,    hereda_permisos: shopify}
- {id: github_pages,   hereda_permisos: shopify}
- {id: hostinger,      hereda_permisos: shopify, nota: "habilitable con permiso escrito del hosting"}
- {id: hosting_compartido, hereda_permisos: shopify, ip_compartida: true}
```

**Reglas del guardián** [inferencia]:
1. Un activo puede coincidir con varios proveedores (CDN + PaaS). En ese caso `prohibido = unión` y `requiere_aviso = el más estricto`.
2. Si `ip_compartida: true` o la IP cae en cualquier rango de proveedor, `escaneo_nivel_ip` queda prohibido siempre.
3. Si la política tiene `fecha_verificacion` de hace más de 180 días, la herramienta avisa que conviene re-verificarla antes de la corrida.
4. Si la detección no es concluyente (solo cabeceras), el activo se trata como «proveedor desconocido»: solo pasivo hasta que el cliente declare dónde vive.

### Lista cerrada de fuentes

**Antes de la firma.** Ninguna hace más tráfico al objetivo que el de un visitante normal; ninguna exige probar propiedad; todas tienen licencia compatible con consultoría.

| # | Fuente | Por qué entra |
|---|---|---|
| 1 | DNS público: A/AAAA/CNAME/MX/TXT/CAA/NS/SOA, `_dmarc`, `_mta-sts`, `_smtp._tls`; DKIM solo con el selector documentado del proveedor del MX | Es el mismo tráfico que genera cualquier visitante o servidor de correo. Detecta al proveedor. Sin AXFR, NSEC walking ni fuerza bruta |
| 2 | RDAP | Datos públicos del registro; no toca al objetivo |
| 3 | crt.sh | CT es público por diseño; sin key; no toca al objetivo. Usar con caché y ≤5 req/min |
| 4 | Cert Spotter (key Small $0) | Respaldo de crt.sh, con términos y límites claros |
| 5 | security.txt (1 GET HTTPS, solo al apex y a `www`) | Está publicado para que lo lean investigadores (RFC 9116). Da el canal de aviso |
| 6 | Una GET a la portada (cabeceras y redirecciones dentro del mismo dominio registrable) | Lo que recibe un visitante. Detecta el proveedor y los controles de cabecera |
| 7 | Un handshake TLS en el 443 | Lo que hace un navegador. Da certificado, emisor y vigencia |
| 8 | Rangos IP publicados por los proveedores (los JSON y CSV de la tabla A.3) | No toca al objetivo; alimenta la detección |
| 9 | Wayback CDX (solo lectura; **nunca** Save Page Now) | Índice de un tercero, sin tráfico al objetivo. Máximo 24 req/min |
| 10 | Shodan search o host lookup (**nunca** `scan`), plan Freelancer o superior | Índice de un tercero. Uso comercial cubierto desde Freelancer. Atribuir a Shodan |
| 11 | Google Web Risk (opcional) | Reputación; licencia comercial con tramo gratis. Safe Browsing no sirve: es solo no comercial |

**Fuera antes de la firma:**

| Fuente | Motivo |
|---|---|
| HIBP por dominio | Exige verificar el dominio, y el plan Core no permite buscar dominios de terceros |
| MDN Observatory | Hace tráfico al objetivo y **publica el historial**: dejaría rastro público de un prospecto |
| SSL Labs | Hace tráfico al objetivo; la licencia exige el permiso del dueño y prohíbe el uso comercial sin acuerdo con Qualys |
| Wappalyzer `live` y envío de URL a VirusTotal | Hacen tráfico al objetivo en tu nombre |
| Censys, SecurityTrails, InternetDB, VirusTotal público, Safe Browsing | Su licencia no cubre consultoría para terceros. Entran solo si el usuario declara una licencia enterprise, o si la licencia la tiene el cliente |
| robots.txt, sitemap y cualquier otra ruta | El brief prohíbe recorrer rutas. security.txt es la única excepción, porque el RFC lo publica para investigadores |

**Después de la firma**, siempre pasando por el guardián y por la política del proveedor:

| Fuente o técnica | Motivo y condición |
|---|---|
| HIBP por dominio | Lo ideal es que el cliente verifique su propio dominio en su cuenta y te comparta el resultado; así evitas el plan Pro y la cesión de datos |
| Enumeración DNS (selectores DKIM comunes, fuerza bruta de subdominios con límite de tasa, intento de AXFR) | Es adivinar o enumerar: va con autorización. Nunca NSEC walking sobre Route 53 |
| testssl.sh o sslyze locales, en lugar de SSL Labs | Mismo resultado, sin los términos de Qualys y sin terceros |
| Análisis de cabeceras local, en lugar del Observatory | Evita publicar el historial del cliente |
| Detección de tecnologías local (fingerprints de Wappalyzer OSS o similar) | Sin licencia comercial de terceros |
| Pruebas L7, DAST y escaneo de puertos | Solo sobre activos cuya política lo permite; escaneo de puertos nunca en IP compartida |

---

## Pendientes [NV] más relevantes para el plan

1. **M365:** la contradicción entre Learn («sin pre-aprobación» solo para Azure) y las RoE (sin aviso para nada). Hay que confirmarla con MSRC.
2. **Netlify:** el texto real de la política de pentest; está detrás de una solicitud.
3. **Shopify:** «Testing against live merchants is prohibited» solo se vio por buscador.
4. **Wix y Namecheap:** no se pudieron leer las cláusulas de los ToS y del AUP.
5. **Términos del Internet Archive:** ¿sigue vigente la cláusula «noncommercial»?
6. **crt.sh:** sin ToS publicado; los límites salen de un foro de 2023.
7. **Censys enterprise:** ¿cubre consultoría? Hay que pedirlo por escrito.
8. **Cabeceras sin documentación oficial:** `server: cloudflare`, `AkamaiGHost`, `x-shopid`, `x-wix-request-id`, `rndr-id`, `x-nf-request-id`, `server: Squarespace`, `x-github-request-id`.
9. **colCERT:** no tiene un procedimiento público de CVD; tampoco hay canal de la SIC para vulnerabilidades.
10. **ccTLD `.co`:** sus términos de RDAP y WHOIS.
