# ESIM Mecanizado

Carga de pedidos de trabajo por máquina, mano de obra, obras como proyecto y Gantt.

- Página: https://esim-mecanizado.pages.dev
- `public/`: la página (index.html y logo).
- `functions/api/`: servidor (login de administradores, clave de visitas y datos) sobre Cloudflare Pages Functions + D1.
- Publicar: `npx.cmd wrangler pages deploy --project-name esim-mecanizado --branch main`

Los datos del taller no se guardan en este repositorio: viven en la base D1 de Cloudflare.
