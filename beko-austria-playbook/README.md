# Beko Austria Playbook

Portal für das Sales-Team von Beko Austria: Cockpit, Agents, Zugänge, Verzeichnis, Datenabgleich – plus Strategic Tasks unter `/strategie/`.
Live: **https://playbook.bekoaustria.com** (Cloudflare Pages + Cloudflare Access)

## Aufbau
| Pfad | Inhalt |
|---|---|
| `public/index.html` | Portal (Cockpit · Agents · Zugänge · Verzeichnis · Daten & Schnittstellen) |
| `public/strategie/index.html` | Strategic Tasks & Projektpläne |
| `public/_worker.js` | Serverlogik (Anmeldung über Cloudflare Access, Rollen, Abgleich mit Aktionskalender/Strategic Tasks/AD-App, Agents, Schnittstelle) |
| `agents-cron/` | kleiner Worker mit Cron-Trigger, startet die Agents werktags |
| `LIESMICH.md` | ausführliche Einrichtung (Variablen, Access, Agents, Mail-Flow) |

## Cloudflare Pages mit diesem Repository verbinden
1. Repository auf GitHub anlegen (z. B. `beko-austria-playbook`, **privat**) und den Inhalt dieses Ordners hochladen (Add file → Upload files, oder `git push`).
2. Cloudflare → Workers & Pages → Create → Pages → **Connect to Git** → Repository wählen.
3. Build-Einstellungen: Framework **None**, Build command **leer**, Build output directory **`public`**.
4. Bindings, Variablen, Secrets und Domain wie in `LIESMICH.md` (Abschnitt 1–2) eintragen, dann neu deployen.
5. Agents-Zeitsteuerung: `agents-cron/` als eigenen Worker anlegen (Dashboard oder `npx wrangler deploy` im Ordner), Secret `HUB_KEY` setzen.

Jeder Push auf `main` deployt automatisch; Daten liegen in Cloudflare KV/D1 und bleiben bei Updates erhalten.

## Datenschutz
Umsätze, Konditionen, Preise und Mengen liegen ausschließlich im Cloudflare-Konto von Beko Austria. Keine Secrets ins Repository – Passwörter, `HUB_KEY`, `AK_PASSWORD`, `CF_API_TOKEN` nur als Cloudflare-Secrets.
