---
title: 'CVSS y KEV: la puntuación no cuenta toda la historia'
date: '2025-01-20'
format: analisis
summary: 'Una vulnerabilidad crítica no siempre es la primera tarea del día. Combinar severidad, evidencia de explotación y contexto del activo permite decidir con mejor criterio.'
cves: ['CVE-2024-55591', 'CVE-2025-21333']
vendors: ['Fortinet', 'Microsoft']
severity: alta
kev: true
sources:
  - name: 'FIRST — Especificación CVSS v3.1'
    url: 'https://www.first.org/cvss/v3.1/specification-document'
  - name: 'CISA — Catálogo KEV'
    url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
  - name: 'NVD — CVE-2024-55591'
    url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-55591'
  - name: 'NVD — CVE-2025-21333'
    url: 'https://nvd.nist.gov/vuln/detail/CVE-2025-21333'
---

> Nota de ejemplo y análisis editorial de archivo. Usa dos casos documentados en enero de 2025 para explicar un método de priorización; no describe la situación actual de un entorno.

## Un número útil, no una decisión completa

CVSS resume características técnicas de una vulnerabilidad. No conoce el inventario de su organización, la segmentación de su red ni el impacto de interrumpir un servicio. Por eso, ordenar una lista de CVE únicamente por su puntuación deja fuera información importante.

El catálogo KEV aporta otra señal: evidencia de explotación conocida. No sustituye el análisis del entorno, pero ayuda a distinguir un problema documentado de otro que además ya tiene un historial de uso real.

## Dos casos, dos preguntas

CVE-2024-55591, con CVSS 9.8, invita a revisar versiones de FortiOS y FortiProxy y la exposición de la administración. CVE-2025-21333, con CVSS 7.8 según Microsoft, requiere verificar los sistemas Windows afectados y el estado de las actualizaciones.

La diferencia numérica no decide por sí sola el orden. Como **criterio editorial**, recomendamos preguntar: ¿el producto está presente?, ¿la versión es vulnerable?, ¿se cumplen las condiciones de ataque?, ¿qué consecuencias tendría sobre este activo?

## Lo que una lista no demuestra

Que una CVE no aparezca en KEV no prueba ausencia de explotación. Que un proveedor sea habitual en Latinoamérica tampoco demuestra un impacto regional. Y que un IOC figure en un feed no confirma que una organización haya sido comprometida.

La severidad alta de esta ficha orienta sobre el tema del análisis; las puntuaciones concretas de cada CVE son las indicadas en sus fuentes.

## Qué hacer

1. **Confirmen aplicabilidad.** Revisen producto, versión, configuración y exposición antes de asignar prioridad.
2. **Combinen señales.** Incluyan CVSS, KEV, criticidad del activo y mitigaciones existentes en la decisión.
3. **Cierren el ciclo.** Asignen una persona responsable, apliquen la corrección oficial y verifiquen el resultado. Conserven evidencia de la revisión, incluso si concluyen que el caso no aplica.
