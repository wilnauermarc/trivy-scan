# Trivy Scan API

REST-API zum Herunterladen von TAR-Archiven mit Projektquellcode, Ausführen eines **Trivy Filesystem Scans** (Vulnerabilities) und Erzeugen einer **CycloneDX SBOM**.

## Features

- Scan-Jobs mit Statusverfolgung (`queued`, `running`, `finished`, `failed`)
- Hintergrundverarbeitung mit asyncio
- Trivy-Ausführung über Docker SDK
- Dateibasierte Speicherung (ein Ordner pro Scan)
- OpenAPI/Swagger unter `/docs`
- Download-Limit: 500 MB, Timeout: 5 Minuten
- **API Key Authentication** mit Rate Limiting (100 Req/min, 5000 Req/h)

## Voraussetzungen

- Docker & Docker Compose
- Docker Socket (für Trivy-Container) – in `docker-compose.yml` bereits eingetragen

> **Projekt weitergeben?** Siehe [SHARING.md](SHARING.md) – dein Freund braucht nur den Projektordner + `docker compose up --build`.

## Schnellstart mit Docker Compose

```bash
# 1. API Keys generieren
cd trivy-scan-api
./manage_keys.sh generate myapp

# 2. Docker starten
docker compose up --build
```

Das Trivy-Image wird beim ersten Start automatisch gezogen.

Die API ist danach erreichbar unter:

- API: http://localhost:8000
- Swagger UI: http://localhost:8000/docs
- ReDoc: http://localhost:8000/redoc
- Health: http://localhost:8000/health

**Wichtig:** Die API Keys müssen **vor** `docker compose up` generiert werden, damit sie im Container verfügbar sind.

## Lokale Entwicklung (ohne Docker)

```bash
cd trivy-scan-api
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
mkdir -p data/scans
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

**Hinweis:** Für echte Scans muss Docker laufen und das Trivy-Image vorhanden sein.

## API-Endpunkte

| Methode | Pfad | Beschreibung |
|---------|------|--------------|
| `POST` | `/api/v1/scans` | Neuen Scan anlegen (mit optionalem `projectPath`) |
| `GET` | `/api/v1/scans` | Alle Scans auflisten |
| `GET` | `/api/v1/scans/{scanId}` | Scan-Status abfragen |
| `GET` | `/api/v1/scans/{scanId}/report` | `vulnerabilities.json` laden |
| `GET` | `/api/v1/scans/{scanId}/sbom` | `sbom.cdx.json` laden |
| `DELETE` | `/api/v1/scans/{scanId}` | Scan und Dateien löschen |

## Authentifizierung

Alle API-Endpunkte erfordern einen **API Key** im Header `X-API-Key`.

### Workflow

**1. API Key generieren (lokal im Projekt):**

```bash
./manage_keys.sh generate myapp
```

Speichert den Key (bcrypt-gehashed) in `data/scans/api_keys.txt`.

**2. Docker starten:**

```bash
docker compose up --build
```

Der Bind Mount (`./data:/app/data`) macht die Keys sofort im Container verfügbar.

**3. API testen:**

```bash
API_KEY="sk_..."  # aus dem generate-Befehl
curl http://localhost:8000/api/v1/scans -H "X-API-Key: $API_KEY"
```

### Key-Management

```bash
./manage_keys.sh generate myapp     # Neuen Key generieren
./manage_keys.sh list               # Alle Keys auflisten
./manage_keys.sh revoke myapp       # Key widerrufen
```

### Rate Limiting

Jeder API Key ist Rate-Limited:
- **100 Requests pro Minute**
- **5000 Requests pro Stunde**

Bei Überschreitung kommt `HTTP 429 Too Many Requests`.

## Verwendungsbeispiele

**Variablen setzen:**

```bash
API_KEY="sk_..."        # Aus ./manage_keys.sh generate
DOWNLOAD_URL="https://github.com/project/archive/main.zip"
```

**Scan starten:**

```bash
curl -X POST http://localhost:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $API_KEY" \
  -d "{\"downloadUrl\": \"$DOWNLOAD_URL\"}"
```

Antwort:
```json
{
  "scanId": "a1b2c3d4e5f6",
  "status": "queued"
}
```

**Mit optionalem `projectPath` (für verschachtelte Archive):**

```bash
curl -X POST http://localhost:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $API_KEY" \
  -d "{\"downloadUrl\": \"$DOWNLOAD_URL\", \"projectPath\": \"path_to_project_folder\"}"
```

Der `projectPath` Parameter ist optional und spezifiziert einen relativen Pfad innerhalb des entpackten Archivs, der als Scan-Ziel verwendet werden soll. Falls nicht angegeben, wird automatisch erkannt (bei genau einem Top-Level-Verzeichnis).

**Status abfragen:**

```bash
curl http://localhost:8000/api/v1/scans/a1b2c3d4e5f6 \
  -H "X-API-Key: $API_KEY"
```

**Alle Scans auflisten:**

```bash
curl http://localhost:8000/api/v1/scans \
  -H "X-API-Key: $API_KEY"
```

**Report (Vulnerabilities):**

```bash
curl http://localhost:8000/api/v1/scans/a1b2c3d4e5f6/report \
  -H "X-API-Key: $API_KEY" | jq .
```

**SBOM (CycloneDX):**

```bash
curl http://localhost:8000/api/v1/scans/a1b2c3d4e5f6/sbom \
  -H "X-API-Key: $API_KEY" | jq .
```

**Scan löschen:**

```bash
curl -X DELETE http://localhost:8000/api/v1/scans/a1b2c3d4e5f6 \
  -H "X-API-Key: $API_KEY"
```

## Workflow

1. Client sendet `POST /api/v1/scans` mit `downloadUrl`
2. API erzeugt `scanId` und legt Job mit Status `queued` an
3. Hintergrund-Worker setzt Status auf `running`
4. Archiv wird heruntergeladen (max. 500 MB, Timeout 5 min)
5. Archiv wird in ein temporäres Arbeitsverzeichnis entpackt
6. Trivy wird per Docker ausgeführt:
   - Vulnerability Scan → `vulnerabilities.json`
   - SBOM (CycloneDX) → `sbom.cdx.json`
7. Bei Erfolg: Status `finished`, bei Fehler: Status `failed` + `errorMessage`

## Speicherung auf der Festplatte

Jeder Scan bekommt einen eigenen Ordner unter `STORAGE_PATH` (Standard: `./data/scans`):

```
data/scans/{scanId}/
├── job.json              # Status, URL, Zeitstempel, Fehler
├── archive.tar           # heruntergeladenes Archiv
└── workspace/
    ├── …                 # entpackter Quellcode
    └── reports/
        ├── vulnerabilities.json
        └── sbom.cdx.json
```

**Wichtig:** 
- Keine Datenbank – alles liegt als Dateien im Verzeichnis
- Docker-Compose nutzt Bind Mount (`./data:/app/data`), daher sind alle Dateien persistent
- Nach `docker compose down` bleiben die Scans erhalten
- Auch API Keys (`data/scans/api_keys.txt`) sind persistent

## Projektstruktur

```
app/
  api/              # REST-Routen & Dependencies
  services/         # Geschäftslogik (Download, Trivy, Scan)
  models/           # Pydantic-Modelle
  workers/          # Hintergrund-Task-Dispatcher
  storage/          # job.json + Dateien pro Scan
  config.py
  logging_config.py
  main.py
tests/
  unit/
  integration/
```

## Konfiguration

Umgebungsvariablen (siehe `.env.example`):

| Variable | Standard | Beschreibung |
|----------|----------|--------------|
| `STORAGE_PATH` | `./data/scans` | Wurzelverzeichnis für alle Scans |
| `DOWNLOAD_MAX_BYTES` | `524288000` | Max. Downloadgröße (500 MB) |
| `DOWNLOAD_TIMEOUT_SECONDS` | `300` | Download-Timeout (5 min) |
| `TRIVY_IMAGE` | `aquasec/trivy:latest` | Trivy Docker Image |
| `LOG_LEVEL` | `INFO` | Log-Level |

## Tests

```bash
pip install -r requirements.txt
pytest -v
```

Mit Coverage:

```bash
pytest --cov=app --cov-report=term-missing
```

Tests in Docker (Python 3.12):

```bash
docker build -f Dockerfile.test -t trivy-scan-api-test .
docker run --rm trivy-scan-api-test
```

## Datenmodell `ScanJob` (in `job.json`)

| Feld | Typ | Beschreibung |
|------|-----|--------------|
| `scan_id` | string | Öffentliche Scan-ID (= Ordnername) |
| `download_url` | string | Quell-URL des TAR-Archivs |
| `project_path` | string | Optionaler relativer Pfad im entpackten Archiv für Trivy-Scan |
| `status` | enum | `queued`, `running`, `finished`, `failed` |
| `created_at` | datetime | Erstellungszeitpunkt |
| `started_at` | datetime | Start der Verarbeitung |
| `finished_at` | datetime | Ende der Verarbeitung |
| `error_message` | string | Fehlermeldung bei `failed` |

## Fehlerbehandlung

- **Download-Fehler:** HTTP-Fehler, Timeout, Größenlimit → Status `failed`
- **Trivy-Fehler:** Docker/Image/Scan-Fehler → Status `failed`
- **Ungültige Archive:** Entpack-Fehler oder unsichere Pfade → Status `failed`
- **Report/SBOM vor Abschluss:** HTTP `409 Conflict`

## Lizenz

MIT (anpassbar)
