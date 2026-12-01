import { getCollection } from 'astro:content';

export async function getPosts() {
  return (await getCollection('posts')).sort(
    (a, b) =>
      b.data.date.getTime() - a.data.date.getTime() || a.id.localeCompare(b.id),
  );
}

export const path = (value = '') =>
  `${import.meta.env.BASE_URL.replace(/\/$/, '')}/${value.replace(/^\//, '')}`;
export const postPath = (id: string) => path(`posts/${id}/`);
export const displayDate = (date: Date) =>
  new Intl.DateTimeFormat('es-419', {
    day: 'numeric',
    month: 'long',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(date);
