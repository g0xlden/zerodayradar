export const site = {
  name: 'ZeroDayRadar',
  description:
    'Vulnerabilidades, amenazas y contexto para quienes defienden Latinoamérica. Señales claras, fuentes abiertas y acciones concretas.',
  // Public site code, not a secret. Use an empty string to disable analytics.
  goatCounterCode: 'g0xlden',
};

export const formats = {
  alerta: {
    label: 'Alerta rápida',
    plural: 'Alertas',
    description:
      'Lo que importa, a quién afecta y qué hacer. Información concreta para priorizar la respuesta.',
    action: 'Leer alerta',
  },
  radar: {
    label: 'Radar semanal',
    plural: 'Radar semanal',
    description:
      'Una mirada de conjunto a las vulnerabilidades y tendencias. Menos ruido para planificar la semana.',
    action: 'Explorar Radar',
  },
  analisis: {
    label: 'Análisis',
    plural: 'Análisis',
    description:
      'El contexto detrás de una amenaza. Ideas para tomar mejores decisiones de seguridad.',
    action: 'Leer análisis',
  },
  noticia: {
    label: 'Noticias',
    plural: 'Noticias',
    description:
      'Noticias de ciberseguridad con resúmenes y enlaces a las fuentes originales.',
    action: 'Leer noticia',
  },
} as const;

export const severities = {
  critica: 'Crítica',
  alta: 'Alta',
  media: 'Media',
  baja: 'Baja',
} as const;
