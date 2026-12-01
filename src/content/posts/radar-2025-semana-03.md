---
title: 'Radar de archivo: dos prioridades para revisar el inventario'
date: '2025-01-19'
format: radar
summary: 'FortiOS y Windows Hyper-V muestran por qué conviene combinar severidad técnica, explotación conocida y exposición del entorno antes de ordenar el trabajo.'
cves: ['CVE-2024-55591', 'CVE-2025-21333']
vendors: ['Fortinet', 'Microsoft']
severity: critica
kev: true
sources:
  - name: 'NVD — CVE-2024-55591'
    url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-55591'
  - name: 'NVD — CVE-2025-21333'
    url: 'https://nvd.nist.gov/vuln/detail/CVE-2025-21333'
  - name: 'Fortinet PSIRT — FG-IR-24-535'
    url: 'https://www.fortiguard.com/psirt/FG-IR-24-535'
  - name: 'Microsoft — Guía de actualización de CVE-2025-21333'
    url: 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-21333'
  - name: 'CISA — Catálogo KEV'
    url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
---

> Ejemplo editorial de archivo para la semana del 13 al 19 de enero de 2025. Es una selección de dos casos, no un top 10 completo ni un informe de monitoreo en tiempo real.

## La señal de la semana

Dos vulnerabilidades con perfiles diferentes ayudan a ordenar la conversación. Una afecta a la administración de equipos de red; la otra permite elevar privilegios en Windows. Ambas requieren contrastar el inventario con el aviso oficial.

## Dos casos para priorizar

### Fortinet · CVE-2024-55591

**CVSS 9.8, crítica. En CISA KEV desde el 14 de enero de 2025.** El bypass de autenticación en FortiOS y FortiProxy vuelve prioritaria la revisión de interfaces administrativas y versiones afectadas.

### Microsoft · CVE-2025-21333

**CVSS 7.8, alta, según Microsoft. En CISA KEV desde el 14 de enero de 2025.** La vulnerabilidad de elevación de privilegios en Windows Hyper-V muestra que una puntuación inferior a 9.0 no equivale a una prioridad baja cuando hay evidencia de explotación.

La severidad y el estado KEV de la ficha resumen esta selección: no se aplican de forma idéntica a todos los casos.

## Tendencias de IOC: sin datos, sin inferencias

Este ejemplo no incorpora una recolección de feeds de IOC. Por lo tanto, **no presenta conteos ni variaciones inventadas**. Cuando existan datos, los agregados deberán identificar la fuente, el período y el método de conteo, sin publicar indicadores crudos.

## Qué hacer esta semana

1. Crucen el inventario con los avisos de Fortinet y Microsoft, incluidos sus requisitos de versión y reinicio.
2. Prioricen la remediación según exposición, criticidad del activo y explotación conocida; no solo por CVSS.
3. Registren las actualizaciones aplicadas y verifiquen las versiones después del cambio. Si no pueden actualizar, evalúen únicamente las mitigaciones admitidas por el proveedor.
