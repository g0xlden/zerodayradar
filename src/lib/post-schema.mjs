import { z } from 'astro/zod';

const safeSourceUrl = z.url().refine((value) => {
  const url = new URL(value);
  return url.protocol === 'https:' && !url.username && !url.password;
}, 'Sources must use HTTPS without embedded credentials.');

export const postSchema = z
  .object({
    title: z.string().trim().min(1).max(160),
    date: z
      .union([z.date(), z.iso.date(), z.iso.datetime({ offset: true })])
      .pipe(z.coerce.date()),
    format: z.enum(['alerta', 'radar', 'analisis', 'noticia']),
    summary: z.string().trim().min(1).max(360),
    cves: z.array(z.string().regex(/^CVE-\d{4}-\d{4,}$/)),
    vendors: z.array(z.string().trim().min(1)),
    severity: z.enum(['critica', 'alta', 'media', 'baja']),
    kev: z.boolean(),
    image: z
      .string()
      .regex(/^noticias\/noticia-[a-f0-9]{24}\.png$/)
      .optional(),
    sources: z
      .array(
        z
          .object({ name: z.string().trim().min(1), url: safeSourceUrl })
          .strict(),
      )
      .min(1),
  })
  .strict()
  .refine((post) => !post.image || post.format === 'noticia', {
    path: ['image'],
    message: 'Only news posts may have a cover image.',
  });
