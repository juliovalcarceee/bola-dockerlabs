# Bola — Writeup (DockerLabs)

Writeup de la máquina **Bola** de [DockerLabs](https://dockerlabs.es), dificultad **Medio**.

Toda la máquina gira en torno a **BOLA — Broken Object Level Authorization**, el riesgo número uno del [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/).

> 📄 **Writeup completo (con capturas):** abre [`index.html`](index.html) — o, con GitHub Pages activado, en la web del repositorio.

## Cadena de ataque

```
BOLA (API) → SSH (steven) → MySQL → baluadmin → sudo unzip → root
```

| Fase | Vulnerabilidad | Explotación |
|------|----------------|-------------|
| Enumeración | API REST sin autenticación | `/user/<id>` filtra 20 usuarios |
| Acceso inicial | BOLA + credencial débil | `steven:steven` por SSH |
| Post-explotación | Credenciales en MySQL (MD5) | Crackeo → `baluadmin:estrella` |
| Movimiento lateral | Reutilización de contraseñas | `su baluadmin` |
| Escalada | `sudo NOPASSWD: unzip` | Extracción del zip con la pass de root |

## Contenido del repo

- `index.html` — writeup completo con capturas de terminal.
- `img/` — capturas de cada fase (SVG).
- `bola.md` — versión del writeup en Markdown.

## Autor

**Julio Valcárcel** · 2026
