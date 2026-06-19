# Projekt weitergeben

Dein Freund braucht **nur Docker** (inkl. Docker Compose). Python, Datenbank oder Trivy müssen nicht separat installiert werden.

## Option 1: Projektordner zippen (empfohlen)

Diese Dateien/Ordner weitergeben:

```
trivy-scan-api/
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── app/
└── scripts/
```

**Beim Freund:**

```bash
unzip trivy-scan-api.zip
cd trivy-scan-api
docker compose up --build
```

Fertig → http://localhost:8000/docs

Beim ersten Start lädt der Container automatisch das Trivy-Image (`aquasec/trivy:latest`).

## Option 2: Nur per `docker run` (ohne Compose)

```bash
docker build -t trivy-scan-api .

docker run -d --name trivy-scan-api \
  -p 8000:8000 \
  -v trivy-scan-data:/app/data \
  -v /var/run/docker.sock:/var/run/docker.sock \
  trivy-scan-api
```

## Option 3: Fertiges Image exportieren

**Du erstellst das Image:**

```bash
docker compose build
docker save trivy-scan-api:latest | gzip > trivy-scan-api-image.tar.gz
```

**Dein Freund importiert es:**

```bash
docker load < trivy-scan-api-image.tar.gz

docker run -d --name trivy-scan-api \
  -p 8000:8000 \
  -v trivy-scan-data:/app/data \
  -v /var/run/docker.sock:/var/run/docker.sock \
  trivy-scan-api:latest
```

## Voraussetzungen beim Freund

- Docker Desktop oder Docker Engine + Compose
- Internet beim ersten Scan (Download des Archivs + ggf. Trivy-Image)
- Unter Linux/macOS: Docker Socket wird gemountet (`/var/run/docker.sock`)

## Was intern passiert

| Komponente | Wo? |
|------------|-----|
| FastAPI-App | Im Container `trivy-scan-api` |
| Trivy-Scan | Separater Container, gestartet über Docker Socket |
| Scan-Daten | Docker Volume `scan-data` → `/app/data/scans/{scanId}/` |

## Speicherung – ganz ohne Datenbank

Pro Scan ein Ordner mit `job.json` (Status, URL, Fehler) plus Reports. Alles im Volume – nach Neustart noch da, per `DELETE` oder Volume-Löschung weg.
