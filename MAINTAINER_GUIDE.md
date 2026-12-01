# Guía de mantenimiento — ZeroDayRadar

Guía operativa en español para administrar **ZeroDayRadar** ([https://g0xlden.github.io/zerodayradar/](https://g0xlden.github.io/zerodayradar/)).

## 1. Arquitectura y flujo general

```text
ThreatPulse-IOC (cron 2x/día)
  → borradores en español (pipeline/state/drafts/)
  → Telegram privado (Publicar / Publicar + X / Descartar)
  → cron cada 15 min (inbox.yml) lee clics con getUpdates
  → commit en src/content/posts/<slug>.md + pipeline/data/publications.csv
  → disparo automático de deploy.yml → GitHub Pages online
```

- **Blog estático (raíz del repo):** Astro + Markdown + GitHub Pages (`$0/mes`).
- **Pipeline editorial (`pipeline/`):** Python 3.11 + `threatpulse-ioc` como dependencia + GitHub Actions.
- **Publicación en X:** manual mediante enlace _Web Intent_ armado por el bot (sin API paga de X).

---

## 2. Secrets y variables en GitHub Actions

Configurar en **Settings → Secrets and variables → Actions** del repositorio. Nunca pegar tokens ni chat IDs en código, commits, issues ni URLs del navegador.

### Secrets (obligatorios para Telegram)

| Secret                           | Uso                                                            | Notas                                                                                                                  |
| -------------------------------- | -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `TELEGRAM_BOT_TOKEN`             | Token del bot creado con `@BotFather`                          | Si se filtra, revocar inmediatamente en `@BotFather` (`/revoke`).                                                      |
| `TELEGRAM_CHAT_ID`               | ID **numérico** del chat privado (ej. `123456789` o `-100...`) | Debe ser solo dígitos (opcionalmente con `-` al inicio). Usar un chat privado de una sola persona si solo vos aprobás. |
| `GOATCOUNTER_TOKEN` _(opcional)_ | Token de API de GoatCounter (permiso `stats`)                  | Necesario solo para incluir visitas/países/UTM en el pie semanal del Radar en Telegram.                                |

### Variables (opcionales)

| Variable           | Valor por defecto                         | Uso                                                                                |
| ------------------ | ----------------------------------------- | ---------------------------------------------------------------------------------- |
| `BLOG_BASE_URL`    | `https://g0xlden.github.io/zerodayradar/` | URL base para links en Telegram y X.                                               |
| `DEPLOY_WORKFLOW`  | `deploy.yml`                              | Workflow que `pipeline.yml` dispara tras aprobar un post.                          |
| `GOATCOUNTER_SITE` | _(vacío)_                                 | Código de sitio de GoatCounter (`g0xlden`) para las consultas de API del pipeline. |

### Cómo verificar las credenciales de Telegram

1. Enviá un primer mensaje a tu bot desde Telegram para abrir el chat.
2. Obtené tu `chat.id` numérico localmente (por ejemplo consultando `getUpdates` desde tu terminal local sin guardar la salida).
3. Cargá `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID` como **Repository secrets**.
4. En la pestaña **Actions**, ejecutá manualmente **Telegram credential check** (`workflow_dispatch`).
5. Si todo está bien, recibís el mensaje `ZeroDayRadar: verificación de secrets OK (GitHub Actions).` en tu Telegram.

---

## 3. Cómo aprobar, publicar y descartar posts en Telegram

El workflow **Draft Telegram candidates** (`draft.yml`) corre dos veces por día (`11:17` y `23:17` UTC). Los domingos además genera el borrador del **Radar semanal** (cubriendo los 7 días UTC previos).

Cada candidato llega a tu chat privado con tres botones:

1. **Publicar:** el siguiente ciclo de **Process Telegram decisions** (`inbox.yml`, cada 15 minutos) crea `src/content/posts/<slug>.md`, actualiza `pipeline/data/publications.csv`, dispara `deploy.yml` en `main` y te responde en Telegram con el link del post (con `utm_source=telegram`).
2. **Publicar + X:** hace lo mismo que **Publicar** y te responde además con un enlace de **Web Intent de X** prearmado (con `utm_source=x`). Abrís el enlace, revisás el texto y publicás manualmente en X.
3. **Descartar:** marca el candidato como descartado en `pipeline/state/state.json` para no volver a sugerirlo. No escribe archivos en el blog ni en el CSV.

> **Tiempos:** entre tu clic y el post online suelen pasar entre 15 y 30 minutos (máximo ~45 min según cola de GitHub Actions y Pages). Si querés procesarlo de inmediato, ejecutá **Process Telegram decisions** manualmente desde la pestaña **Actions**.

### Publicar una nota de análisis manual

1. Creá un archivo `src/content/posts/<slug>.md` (slug en minúsculas, ASCII y guiones) respetando el frontmatter obligatorio (`title`, `date`, `format: analisis`, `summary`, `cves`, `vendors`, `severity`, `kev`, `sources`).
2. Respetá las reglas editoriales: español LATAM (**ustedes**), sin IOCs crudos ni links externos inline en el cuerpo (las fuentes van en `sources`).
3. Validá localmente con `npm run build` (ejecuta `scripts/validate-posts.mjs` y compila Astro) y abrí un PR a `main`. Al mergear, `deploy.yml` publica automáticamente.

---

## 4. Cómo editar la lista de vigilancia y umbrales (sin tocar código)

### Lista de vigilancia LATAM (`pipeline/config/watchlist.yaml`)

Define qué fabricantes y productos tienen prioridad para alertas:

```yaml
Microsoft: [Microsoft, Windows, Outlook, SharePoint, Exchange]
Fortinet: [Fortinet, FortiOS, FortiProxy, FortiGate, FortiManager]
MikroTik: [MikroTik, RouterOS, WinBox]
```

- La **clave** es el nombre del fabricante que aparece en `vendors`, en el CSV y en los hashtags de X.
- La **lista** contiene los nombres de productos/alias que el pipeline busca en NVD y CISA KEV.
- Para agregar o quitar un vendor/producto, editá `pipeline/config/watchlist.yaml` y abrí un PR.

### Umbrales, hosts permitidos y remediaciones (`pipeline/config/settings.yaml`)

- `alert_days`: ventana de días recientes de NVD para candidatos de alerta (por defecto `3`).
- `alert_min_cvss`: puntaje CVSS mínimo para alertas fuera de CISA KEV (por defecto `9.0`; cualquier CVE en KEV que coincida con la watchlist entra sin importar el CVSS).
- `allowed_hosts`: dominios oficiales adicionales permitidos en `sources[].url` (además de `nvd.nist.gov` y `cisa.gov`). **Nunca** agregues hosts de feeds de IOC ni dominios sospechosos.
- `remediations`: remediaciones verificadas por CVE (con campos `action` y `url` oficial) cuando querés reemplazar la recomendación genérica del fabricante.

---

## 5. Cómo leer las métricas

ZeroDayRadar sigue cuatro indicadores semanales, sin cookies ni APIs pagas:

1. **Visitas al blog (por post y por formato):** registradas en [GoatCounter](https://g0xlden.goatcounter.com) (`src/config.ts` usa el código público `g0xlden`). Verificá que la URL configurada en GoatCounter sea `https://g0xlden.github.io/zerodayradar/`.
2. **Porcentaje de visitas desde LATAM:** calculado por país en GoatCounter y resumido automáticamente al pie del Radar semanal en Telegram (nunca se publica en el blog).
3. **Clics desde X vs. Telegram:** medidos mediante parámetros UTM (`utm_source=x` / `utm_source=telegram`, `utm_medium=social`, `utm_campaign=<slug>`).
4. **Tasa de aprobación en Telegram:** porcentaje de candidatos enviados en la semana que terminaron publicados. Si cae demasiado, ajustá `pipeline/config/watchlist.yaml` o `alert_min_cvss`.

### Registro histórico (`pipeline/data/publications.csv`)

Cada post aprobado agrega una fila automáticamente:

```csv
date,format,cves,vendors,channel
2025-03-08,alerta,CVE-2025-12345,Fortinet,blog+x
```

---

## 6. Reglas de seguridad y controles de CI

- **Cero IOCs crudos en el repo ni en el blog:** los feeds con restricciones (OpenPhish, CERT.pl, CINS, Emerging Threats, Tor) se procesan solo en un directorio temporal del runner y únicamente se publican conteos agregados con atribución.
- **Doble barrera de validación:**
  - `pipeline/iocs.py` bloquea IPs (v4/v6), dominios, URLs no autorizadas, ofuscación (`[.]`, `(.)`, `hxxp`, encodings múltiples) y hashes (MD5/SHA-1/SHA-256/SHA-512) antes de generar o publicar borradores.
  - `scripts/validate-posts.mjs` valida frontmatter estricto, prohíbe HTML crudo/imágenes embebidas/links externos inline y bloquea IOCs antes de cada build de Astro.
- **CI automático (`.github/workflows/ci.yml` y `deploy.yml`):**
  - Tests unitarios del pipeline (`pytest`), escaneo de IOCs (`pipeline/iocs.py`), verificación cruzada pipeline → blog (`validate-posts.mjs`) y **gitleaks** sobre todo el historial Git.
  - Lint (`eslint` + `prettier`), `astro check`, tests del blog y build estático.
  - Actions fijadas por SHA de commit y permisos mínimos (`contents: read` por defecto; `pages: write` solo en el job de deploy).

---

## 7. Solución de problemas

- **`Telegram sendMessage failed (HTTP 400)` en `Telegram credential check`:** suele deberse a que `TELEGRAM_CHAT_ID` no es un número válido (o el usuario todavía no le envió ningún mensaje inicial al bot). Corregí el secret con el ID numérico y volvé a correr el workflow.
- **El post se aprobó en Telegram pero no aparece online:** revisá en **Actions** los runs de **Process Telegram decisions** y **Blog checks and GitHub Pages**. Si el deploy falló por un problema transitorio, podés re-ejecutar **Blog checks and GitHub Pages** manualmente en `main`.
- **Los workflows programados dejaron de correr:** GitHub desactiva los `schedule` tras 60 días sin commits en el repositorio. Reactivalos desde **Actions → workflow → Enable workflow**.
- **Una fuente de ThreatPulse-IOC falla:** el pipeline continúa con las fuentes disponibles y te envía un aviso en Telegram indicando qué fuente falló.
