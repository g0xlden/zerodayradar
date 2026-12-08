---
title: Vulnerabilidad crítica en Microsoft Exchange Server bajo ataque activo sin
  parche definitivo disponible
date: '2026-12-08T19:30:18.786722-03:00'
format: noticia
summary: Se detectó una vulnerabilidad de ejecución de código en la interfaz web de
  Microsoft Exchange Server que está siendo explotada activamente. El fallo afecta
  a instalaciones locales y permite comprometer las sesiones de los usuarios al abrir
  correos maliciosos. La compañía reanudó una medida defensiva temporal mientras se
  desarrolla una solución permanente.
cves: []
vendors: []
severity: baja
kev: false
sources:
- name: The Hacker News
  url: https://thehackernews.com/2026/12/new-microsoft-exchange-zero-day-cve.html
image: noticias/noticia-7ba5cdccf5e30270126459cf.png
---

Una falla de seguridad recientemente descubierta en la interfaz web de correo de Microsoft Exchange Server está siendo utilizada en ataques activos en la actualidad. El problema radica en la forma en que el sistema procesa correos electrónicos especialmente diseñados, los cuales pueden ejecutar código malicioso dentro de la sesión del navegador del lector cuando se cumplen ciertas condiciones de interacción. La vulnerabilidad afecta a las implementaciones locales de Exchange Server en cualquier nivel de actualización, mientras que los servicios en la nube de la misma plataforma permanecen seguros.

El problema es relevante porque el atacante no requiere una cuenta propia para operar y el script malicioso puede leer o enviar correos suplantando a la víctima. Hasta el momento no existe una actualización permanente disponible por parte del proveedor, por lo que las organizaciones enfrentan un riesgo significativo en sus servidores locales. Las versiones más antiguas que ya se encuentran fuera de soporte oficial no recibirán ninguna corrección futura, quedando expuestas de forma permanente a este tipo de amenazas.

Como medida defensiva provisional, el proveedor ha reactivado una protección temporal previamente utilizada para un fallo similar. En los servidores que ejecutan actualizaciones recientes, el servicio de mitigación de emergencia aplica esta protección de manera automática, aunque aquellos administradores que la removieron siguiendo indicaciones previas deben verificar su estado actual mediante comandos específicos. En entornos desconectados o servidores que no pueden usar el servicio automático, los administradores pueden aplicar la defensa manualmente utilizando las herramientas oficiales provistas por la compañía.

La aplicación de esta medida de mitigación temporal conlleva ciertos efectos secundarios conocidos que afectan la funcionalidad de la plataforma, tales como problemas al imprimir calendarios, fallas en la visualización de imágenes incrustadas en los mensajes y errores en calendarios publicados. Además, la defensa no ofrece protección en navegadores obsoletos que carecen del soporte necesario. El proveedor aclaró que esta acción es únicamente un recurso temporal y no sustituye a la actualización definitiva que será publicada más adelante sin una fecha confirmada.

La presencia de tecnologías de Microsoft y plataformas de correo como Outlook y Exchange en Latinoamérica resalta la importancia de que las empresas de la región con servidores locales revisen urgentemente el estado de sus sistemas. Los administradores locales deben verificar si las mitigaciones temporales están activas y evaluar los efectos secundarios en sus operaciones diarias mientras esperan el parche definitivo, especialmente considerando el riesgo elevado que implican las vulnerabilidades de alto impacto sin una solución permanente inmediata.
