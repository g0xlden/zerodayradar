# Aprendizaje y arquitectura del pipeline

El objetivo de ZeroDayRadar es ayudar a priorizar parches en LATAM. No requiere
un servidor propio ni un modelo de lenguaje. La automatización prepara
borradores; una persona decide qué publicar.

## Recorrido de un borrador

~~~mermaid
flowchart TD
    A["GitHub Actions: dos veces al día"] --> B["ThreatPulse-IOC: NVD, CISA KEV y feeds"]
    B --> C["Selección LATAM y plantillas en español"]
    C --> D["Filtro de contenido público y borrador en Git"]
    D --> E["Telegram privado: tres botones"]
    E --> F["GitHub Actions: getUpdates cada 15 minutos"]
    F -->|Descartar| G["Registrar descarte"]
    F -->|Publicar o Publicar + X| H["Commit de Markdown, estado y CSV"]
    H --> I["Disparo explícito del despliegue de Pages"]
    I --> J["Respuesta en Telegram; Web Intent si corresponde"]
    I --> K["Enlace del blog disponible"]
    K --> L["Aviso opcional al canal público: título, CVE y enlace"]
~~~

## Decisiones

- **Sondeo en lugar de webhook.** getUpdates y cron no requieren un endpoint
  público ni mantenimiento continuo. Se persiste el último update_id procesado
  más uno y se comprueba que el clic provenga del chat configurado. El estado
  compartido evita publicar dos veces, aunque Telegram repita un clic.
- **Confirmación después del commit.** Un push con GITHUB_TOKEN no inicia
  el flujo habitual de Pages por eventos push. El proceso invoca
  workflow_dispatch después de guardar contenido y deja una marca de despliegue
  pendiente hasta que GitHub acepte la solicitud. El commit de estado también
  permite recuperar mensajes que Telegram no haya recibido. El horario de
  GitHub Actions no garantiza un máximo de 45 minutos si hay demoras.
- **Canal público opcional.** Creen un canal público en Telegram, agreguen al
  bot existente como administrador con permiso de publicar y guarden el
  `@nombre_del_canal` o ID `-100…` en el secreto `TELEGRAM_PUBLIC_CHANNEL_ID`.
  No cambien el chat privado. Los avisos se guardan aparte y se envían cuando
  el enlace de la entrada aprobada ya responde; si falla el envío, se reintenta
  en la próxima ejecución. Sin el secreto, se omiten los avisos. El canal
  recibe solo título, CVE si los hay y enlace, sin botones ni indicadores crudos.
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

- **config/watchlist.yaml:** agreguen un proveedor y sus alias para adaptar
  las alertas a su entorno. Las coincidencias de texto son una señal de
  prioridad, no una confirmación de que el producto esté instalado.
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
