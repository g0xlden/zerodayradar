# Aprendizaje y arquitectura del pipeline

El objetivo de ZeroDayRadar es ayudar a priorizar parches y seguir noticias
de ciberseguridad en LATAM. No requiere un servidor propio. La automatización
prepara borradores; una persona decide qué publicar.

## Recorrido de un borrador

~~~mermaid
flowchart TD
    A["GitHub Actions: tres veces al día"] --> B["ThreatPulse-IOC: NVD, CISA KEV y feeds"]
    A --> K["RSS de noticias: Gemini con respaldo de GitHub Models"]
    B --> C["Selección LATAM y plantillas en español"]
    C --> D["Filtro de contenido público y borrador en Git"]
    K --> D
    D --> E["Telegram privado: tres botones"]
    E --> F["GitHub Actions: getUpdates cada 15 minutos"]
    F -->|Descartar| G["Registrar descarte"]
    F -->|Publicar o Publicar + X| H["Commit de Markdown, estado y CSV"]
    H --> I["Disparo explícito del despliegue de Pages"]
    I --> J["Respuesta en Telegram; Web Intent si corresponde"]
~~~

## Decisiones

- **Horarios y prioridad.** Los borradores se preparan a las 08:17, 14:17 y
  20:17 de Argentina, con cron-job.org como disparador externo. En la ventana
  configurada se incluyen todos los CVE en CISA KEV, sin importar el puntaje,
  y los demás solo si coinciden con la lista de vigilancia y tienen CVSS de
  8.8 o más. El estado guarda dos cupos independientes por día de Argentina:
  hasta tres alertas y tres noticias. Dentro de las alertas, KEV va primero.
  El Radar dominical no cuenta para esos límites.
- **Noticias.** Se leen únicamente los RSS de BleepingComputer, The Hacker
  News y WeLiveSecurity, definidos en config/news.yaml. Gemini Flash-Lite
  redacta un título, un resumen breve para Telegram y X y una nota original
  de cuatro a seis párrafos en español neutro. Lee el texto principal de
  la página aprobada o, si no está disponible, usa el extracto del RSS.
  Solo añade contexto latinoamericano si la fuente menciona un país de la
  región o un producto o proveedor de la lista de seguimiento. Para
  habilitarlo sin costo, creen una clave del nivel gratuito en
  [Google AI Studio](https://aistudio.google.com/apikey) y guárdenla como
  **GEMINI_API_KEY** con **New repository secret** en
  [Secrets de Actions](https://github.com/g0xlden/zerodayradar/settings/secrets/actions).
  No compartan la clave en chats, logs ni commits. En cada corrida se consulta
  el catálogo disponible para esa clave. Se prueban primero las preferencias
  de config/news.yaml y después otros modelos Flash-Lite o Flash compatibles.
  Si la consulta falla por un motivo distinto de HTTP 429, se usan las
  preferencias configuradas. Un HTTP 404
  pasa al siguiente modelo en la misma corrida. Si falta la clave o Gemini
  no devuelve un resumen válido, se intenta con GitHub Models.
  Se dejan de hacer solicitudes a un
  proveedor que devuelva HTTP 429 durante esa corrida. Si no se obtiene un
  resumen, se avisa en Telegram sin descartar los borradores ya generados
  ni interrumpir las alertas. Se rechazan coincidencias textuales largas y
  contenido inseguro; el enlace al artículo va en las fuentes. Las noticias
  pasan por los mismos tres botones. Al aprobar una noticia se guarda una
  portada PNG en public/noticias/; las alertas no cambian. El flujo manual
  **News preview** genera hasta tres borradores reales con portadas y los
  sube como artefacto, sin tocar Telegram, el estado ni el CSV.
- **Sondeo en lugar de webhook.** getUpdates y cron no requieren un endpoint
  público ni mantenimiento continuo. El sondeo se programa en los minutos
  07, 22, 37 y 52 de cada hora (UTC). Se persiste el último update_id procesado
  más uno y se comprueba que el clic provenga del chat configurado. El estado
  compartido evita publicar dos veces, aunque Telegram repita un clic.
- **Confirmación después del commit.** Un push con GITHUB_TOKEN no inicia
  el flujo habitual de Pages por eventos push. El proceso invoca
  workflow_dispatch después de guardar contenido y deja una marca de despliegue
  pendiente hasta que GitHub acepte la solicitud. El commit de estado también
  permite recuperar mensajes que Telegram no haya recibido. El horario de
  GitHub Actions no garantiza un máximo de 45 minutos si hay demoras.
- **Datos de terceros.** ThreatPulse-IOC se instala desde un commit fijo sin
  copiar su código. Los indicadores crudos no se publican en el blog ni en X.
  En el Radar se publican cantidades atribuidas a cada fuente y cambios
  respecto de la semana anterior, nunca las listas. Cada Radar del domingo
  cubre los siete días completos previos en UTC (del domingo anterior al
  sábado). Se cita un extracto en
  inglés de NVD si pasa el filtro y no describe cómo reproducir el problema.
  Las referencias enlazan a NVD y
  CISA. Si KEV no responde, el texto indica que el estado está sin datos;
  el frontmatter conserva el booleano que exige el blog.
- **Métricas privadas.** El pie del Radar contiene visitas por entrada y
  formato, porcentaje desde LATAM, visitas identificadas como X o Telegram
  por UTM y porcentaje de candidatos enviados durante la semana que se
  aprobaron. Se calcula al enviar el mensaje, sin guardarlo en el Markdown
  ni en el estado público. Si no hay datos de GoatCounter, se indica.

## Qué revisar y cómo extenderlo

- **config/watchlist.yaml:** agreguen un proveedor y sus alias de productos
  para adaptar las alertas a su entorno. El nombre del proveedor solo cuenta
  como coincidencia si también figura entre sus alias. Las coincidencias de
  texto son una señal de prioridad, no una confirmación de que el producto
  esté instalado.
- **feeds.py y generator.py:** revisen el JSON de ThreatPulse y distingan
  severidad (CVSS), explotación observada (KEV) y exposición propia. Si
  falta una versión corregida verificada, la alerta remite a la actualización
  del fabricante en lugar de inventar una recomendación específica.
- **publishing.py y analytics.py:** sigan el registro de decisiones sin
  consultar secretos. Si cambia el proveedor de analítica, conserven las
  cuatro métricas y no las lleven al contenido público.
- **iocs.py y tests/:** ejecuten las pruebas al cambiar filtros o plantillas.
  Un borrador bloqueado se reporta en Telegram; no desactiven el filtro para
  publicarlo. Para aprobar un candidato válido, elijan **Publicar** o
  **Publicar + X**; revisen el texto en X antes de enviarlo.
