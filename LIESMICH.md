# Beko Austria Playbook – playbook.bekoaustria.com

Portal mit gemeinsamem Login, Zugängen je Person und App und automatischem Datenabgleich zwischen den Apps.

| Pfad | Inhalt |
|---|---|
| `/` | Cockpit · Zugänge · Verzeichnis · Daten & Schnittstellen |
| `/strategie/` | Strategic Tasks & Projektpläne (läuft direkt im Playbook) |

## 1. Pages-Projekt
| Schritt | Was |
|---|---|
| 1 | Workers & Pages → Create → Pages → **Upload assets**: Inhalt des Ordners `public` (oder GitHub-Repo, Build output directory `public`) |
| 2 | Bindings: KV **`PLAYBOOK`** (neu), KV **`STRATEGIE`** (Namespace der Strategic Tasks), optional KV **`KALENDER`** (Aktionskalender – nur nötig, wenn die API-Verbindung unten nicht genutzt wird), optional D1 **`ADAPP_DB`** (Datenbank `kondition2027` der AD-App – wird nur gelesen) |
| 3 | Custom domain `playbook.bekoaustria.com` |
| 4 | Variablen/Secrets (Tabelle unten), danach neu deployen |

| Variable | Zweck |
|---|---|
| `ADMIN_EMAILS` | **Pflicht**: E-Mails mit vollem Zugang (Komma) – vergeben alle weiteren Zugänge im Playbook |
| `ACCESS_TEAM`, `ACCESS_AUD` | Cloudflare Access (Team-Name, AUD-Tag der Playbook-App; mehrere AUD mit Komma) |
| `AK_URL`, `AK_PASSWORD` (Secret) | Verbindung zum Aktionskalender über dessen API, z. B. `https://aktionskalender.bekoaustria.com` und dessen Admin-Passwort (`ADMIN_PASSWORD` des Kalender-Projekts) |
| `HUB_KEY` (Secret) | Schlüssel für die Schnittstelle anderer Apps (`/api/hub/…`) |
| `CF_API_TOKEN` (Secret), `CF_ACCOUNT_ID`, `ACCESS_GROUPS` | optional: Zugänge automatisch in Cloudflare-Access-Gruppen schreiben. Token-Recht „Access: Organizations, Identity Providers, and Groups – Edit“. `ACCESS_GROUPS` = JSON, z. B. `{"playbook":"<id>","adapp":"<id>","inc":"<id>","incmm":"<id>","incep":"<id>","budget":"<id>","aktionen":"<id>"}` |
| `ADMIN_PASSWORD`, `VIEW_PASSWORD` | nur ohne Access (Übergang) |

## 2. Zugänge
- Unter **Zugänge** je Person: Name, Abteilung(en), Rollen-Vorlage, je App abweichend ✎ Bearbeiten / 👁 Lesen / – kein Zugang, aktiv ja/nein.
- Vorlagen: Admin, Sales Director, Geschäftsführung, Key Account, Außendienst, Innendienst, Marketing, Produktmanagement, Supply Chain, Finance, Nur lesen.
- Wirkung: Cockpit und Kacheln zeigen nur freigegebene Apps; Strategic Tasks prüft das Recht bei jedem Lesen/Speichern; mit `ACCESS_GROUPS` werden die Access-Gruppen der anderen Apps beim Speichern angepasst → ohne Zugang kommt man nicht hinein.
- In Zero Trust je App die Policy auf **Include → Access Group** (die jeweilige Gruppe) umstellen. Beim Aktionskalender nur den Pfad `/admin` schützen – Händlerseite und `/api` bleiben offen.
- Innerhalb von AD-App, Incentives und Aktionskalender gelten zusätzlich deren eigene Rollen (z. B. AD-Rollen in der AD-App).

## 3. Automatischer Datenabgleich
Läuft beim Öffnen des Playbooks (höchstens alle 10 Minuten), nach Änderungen an Zugängen/Verzeichnis/Stock-Liste, beim Speichern in Strategic Tasks und per Knopf „Jetzt abgleichen“.

| Von → nach | Was |
|---|---|
| Verzeichnis → Strategic Tasks | Personen und Abteilungen mit E-Mails (Verantwortliche, Projektteams, Outlook- und Meilenstein-Mails); dort als „Playbook“ markiert und schreibgeschützt |
| Verzeichnis → Aktionskalender | Playbook-Team (Namen → E-Mails) und Verteiler Supply Chain · Außendienst · Innendienst (aus den Abteilungen) |
| Aktionskalender → Strategic Tasks | jede geplante Aktion (auch Deal of the Month) und die Live-Planung als Aufgabe „Aktionskalender“: Zeitraum, Verantwortliche, Checkliste als Meilensteine mit berechneten Terminen (Forecast-Regel, Werktage ab Monatsanfang), Fortschritt; erscheint in Zeitplan, Forecast-Agenda und Cockpit |
| Strategic Tasks → Aktionskalender | abgehakte Meilensteine werden in der Checkliste der Aktion abgehakt („erledigt“ gewinnt) |
| Stock-Liste ↔ Aktionskalender | zentral im Playbook hochladen → Deal of the Month im Kalender; neuere Liste im Kalender → Playbook übernimmt sie |
| AD-App → Cockpit | Kennzahlen aus der D1-Datenbank (Vereinbarungen, Besuchsberichte, Planungen, Kunden mit Zielen) – nur lesend, Tabellen werden automatisch erkannt |
| Budget, Incentives → Cockpit | Kennzahlen per Excel-Upload (Spalten App, Kennzahl, Wert, Hinweis) oder automatisch über die Schnittstelle |

## 4. Schnittstelle für weitere Apps (Server zu Server, Header `X-Hub-Key: <HUB_KEY>`)
| Aufruf | Zweck |
|---|---|
| `GET /api/hub/directory` | Verzeichnis `{ "Name oder Abteilung": ["mail", …] }` |
| `GET /api/hub/stock` | aktuelle Excess/Aged-Stock-Liste |
| `POST /api/hub/feed/<app>` | Kennzahlen und Termine senden: `{ "kpis":[{"label","value","hint"}], "events":[{"date":"JJJJ-MM-TT","text","who"}] }` – `<app>` = `inc`, `incmm`, `incep`, `budget`, `adapp` … |

Damit können Incentive-Apps und Budget-Werkzeug mit einem kleinen Update ihre Stände automatisch melden und das Verzeichnis übernehmen.

## 5. Agents (Reiter „Agents“)
Laufen im Playbook auf Cloudflare – regelbasiert, ohne externen KI-Dienst. Umsätze, Konditionen, Preise und Mengen bleiben in euren Systemen (Cloudflare-Konto); Claude speichert davon nichts.

| Agent | Wann | Was |
|---|---|---|
| Forecast-Agent | 7 Tage und 1 Tag vor jedem Forecast-Meeting | mengenrelevante Aktionen/Aufgaben des Meetings, Mengen je Gerät aus den Aktionen, offene Schritte → Supply Chain + Verantwortliche |
| Deal-of-the-Month-Agent | 1. Werktag des Monats und bei neuer Stock-Liste in der Planungswoche | Geräte aus der Excess/Aged-Stock-Liste vorschlagen (aged zuerst, dann Lageralter, Menge); legt die Aktion „Deal of the Month <Monat>“ mit diesen Geräten im Aktionskalender an (abschaltbar) → Produktmanagement / Sales |
| Termin- & Überfällig-Agent | werktags | je Person überfällige und kommende Schritte (7 Tage) aus Aktionskalender und Strategic Tasks; montags Wochenbericht an die Admins |
| Aktions-Planungs-Agent | werktags | verpasstes Forecast-Meeting, Negotiation nach Pre-Order, Deal-of-the-Month-Regeln, Aktionen ohne Geräte, fehlende Aktions-HEK (≤ 21 Tage vor Start), überfällige Schritte, Verantwortliche ohne E-Mail, Überlagerung desselben Geräts in zwei Aktionen – meldet nur neue Punkte |

Einrichtung:
1. Im Reiter „Agents“ die Power-Automate-Mail-Adresse eintragen (gleicher Mail-Flow wie für die Meilenstein-Mails: Trigger „When an HTTP request is received“ → „Send an email (V2)“ mit `mail.to`, `mail.cc`, `mail.subject`, `mail.body` als HTML).
2. Zeitsteuerung: Workers & Pages → Create → **Worker** „playbook-agents“ → Code aus `cron/worker.js` einfügen → Variablen `PLAYBOOK_URL` = `https://playbook.bekoaustria.com`, Secret `HUB_KEY` (gleicher Wert wie im Playbook) → Settings → Triggers → **Cron** `30 5 * * 1-5` (werktags 6:30/7:30 Uhr Wien).
3. Cloudflare Access: für `playbook.bekoaustria.com/api/agents/cron` und `playbook.bekoaustria.com/api/hub/*` eine eigene Access-Anwendung mit Policy **Bypass** anlegen – diese Aufrufe sind über `HUB_KEY` geschützt.
4. „Probelauf (ohne Mail)“ zeigt das Ergebnis im Playbook; „Jetzt ausführen und senden“ verschickt sofort (je Tag/Termin höchstens einmal).

## 6. Aktionskalender v31 – Erfassen per Sprache, Text und Kalkulation
Planung → Aktion → „Geräte & Preise erfassen“: sprechen oder tippen („BEP 64110 BB Aktions-HEK 449 Menge 10 vom 15. bis 31.“, „Bundle aus WMB 71443 und 2 mal DCU 7230 für 899“) oder die Kalkulation (Excel) einlesen – Spalten Modell/Material, Aktions-HEK, Menge, Bundle/Set (+ Stück im Bundle), Ampel werden erkannt. Vorschau prüfen → „In die Aktion übernehmen“. Alles passiert im Browser und im Aktionskalender. Hinweis: Die Spracherkennung von Chrome/Edge verarbeitet das Gesprochene beim Browser-Hersteller – wer Preise nicht sprechen will, tippt oder liest die Kalkulation ein.

## Update
`public/index.html` (Portal) bzw. `public/strategie/index.html` ersetzen und neu deployen – Daten in KV bleiben.
