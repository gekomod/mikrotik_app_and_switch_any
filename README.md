# MikroTik Central

Centralny panel zarządzania routerami MikroTik i przełącznikami. Backend Go, SQLite, pojedynczy kontener Docker.

## Pierwsze uruchomienie

1. Sklonuj repozytorium.
2. Uruchom:
   ```bash
   docker compose up -d --build
   ```
3. Otwórz `http://ADRES_SERWERA:3099`.
4. Kreator pierwszego uruchomienia poprosi o utworzenie konta administratora (login i hasło minimum 12 znaków).

Baza SQLite jest przechowywana w wolumenie Dockera `mikrotik_central_data` i przetrwa aktualizacje kontenera.

## Docker

- Port aplikacji i kontenera: **3099/tcp**
- Healthcheck: `/api/health`
- Dane: `/app/data/mikrotik-central.db`
- Obraz publikowany przez GitHub Actions do GHCR: `ghcr.io/gekomod/mikrotik-central`

Po opublikowaniu obrazu można użyć `docker compose pull && docker compose up -d`.

## API (obecny fundament)

- `GET /api/health`
- `GET /api/setup/status`
- `POST /api/setup/complete`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/dashboard`
- `GET /api/devices`

## Ważne

To jest początkowy fundament aplikacji: kreator administratora, logowanie, dashboard startowy, SQLite i CI/CD Docker. Połączenia RouterOS, SNMP, zarządzanie switchami, operacje konfiguracyjne i pełny monitoring będą dodawane etapami.

Przed wystawieniem panelu poza zaufaną sieć należy umieścić go za HTTPS reverse proxy. Sesje tego wczesnego wydania są przechowywane w pamięci procesu i wygasają po restarcie; trwałe sesje, CSRF i MFA są zaplanowane przed wdrożeniem produkcyjnym.
