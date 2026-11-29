# MikroTik Central

Panel zarządzania infrastrukturą MikroTik. Backend Go, SQLite, frontend bez Node.js w runtime, jeden kontener Docker.

## Pierwsze uruchomienie

1. Uruchom `docker compose up -d`.
2. Otwórz `http://ADRES_SERWERA:3099`.
3. Kreator pierwszego uruchomienia utworzy konto administratora — hasło musi mieć minimum **8 znaków**.
4. Po zalogowaniu dodaj MikroTik z włączoną usługą **www-ssl / RouterOS REST API**.

Kreator konfiguracji i logowania są osobnymi ekranami bez menu bocznego.

## Funkcje obecnego wydania

- Konto administratora, logowanie i wylogowanie.
- Flota urządzeń: dodawanie, test połączenia, usuwanie i odczyt statusu.
- Połączenie z RouterOS 7 przez HTTPS REST API (domyślny port 443).
- Odczyt zasobów urządzenia, wersji RouterOS, interfejsów, VLAN, bridge i adresacji IP.
- Zarządzanie portami (włączanie/wyłączanie), odczyt reguł firewall filter/NAT/mangle, dodawanie i usuwanie reguł.
- Podstawowy audyt bezpieczeństwa: aktywne usługi telnet/ftp/www i obecność reguł firewall filter.
- Sprawdzenie dostępności aktualizacji RouterOS; instalacja jest oddzielną, ręcznie potwierdzaną operacją.
- Komendy tylko do odczytu z listy dozwolonych szablonów.
- Eksport konfiguracji RouterOS do pliku RSC, lista backupów i pobieranie kopii.
- Dziennik operacji wykonywanych w panelu.
- Jasny interfejs oparty na dostarczonym wzorcu Panel MikroTik.

## Bezpieczeństwo i dane

- Hasła konta są przechowywane jako skróty bcrypt.
- Hasła dostępowe do urządzeń są szyfrowane AES-256-GCM.
- Klucz szyfrowania jest generowany przy pierwszym uruchomieniu i zapisywany jako `/app/data/app.key` z uprawnieniami 0600.
- Baza SQLite, klucz szyfrowania i kopie konfiguracji znajdują się w trwałym katalogu danych `/app/data`.
- **Nie usuwaj wolumenu `mikrotik_central_data` przy aktualizacji.** Utrata `app.key` uniemożliwi odszyfrowanie zapisanych haseł urządzeń.
- Opcja pominięcia weryfikacji certyfikatu TLS jest przeznaczona wyłącznie dla urządzeń z certyfikatem self-signed w zaufanej sieci.

Przed wystawieniem panelu poza zaufaną sieć umieść go za HTTPS reverse proxy. Sesje bieżącej wersji są przechowywane w pamięci procesu i wygasają po restarcie.

## Ograniczenia tego etapu

Obecny konektor urządzeń obsługuje RouterOS REST API przez HTTPS. Obsługa SSH, SNMP, pełna edycja firewall/VLAN/bridge/portów, monitoring historyczny, syslog na żywo i wielourządzeniowa kolejka operacji wymagają dalszej implementacji — nie są symulowane jako działające funkcje.

## Docker

- Port: **3099/tcp**
- Healthcheck: `/api/health`
- Baza: `/app/data/mikrotik-central.db`
- Klucz: `/app/data/app.key`
- Obraz: `ghcr.io/gekomod/mikrotik-central`

## API

- `GET /api/health`
- `GET /api/setup/status`
- `POST /api/setup/complete`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/dashboard`
- `GET/POST /api/devices`
- `POST /api/devices/test`
- `GET /api/devices/{id}/resource`
- `GET /api/devices/{id}/interfaces`
- `GET /api/devices/{id}/network`
- `GET /api/devices/{id}/firewall`
- `POST /api/devices/{id}/firewall`
- `DELETE /api/devices/{id}/firewall/{table}/{ruleID}`
- `POST /api/devices/{id}/interfaces/toggle`
- `GET /api/devices/{id}/security`
- `POST /api/devices/{id}/command`
- `POST /api/devices/{id}/backup`
- `POST /api/devices/{id}/update/check`
- `POST /api/devices/{id}/update/install`
- `POST /api/devices/{id}/restart`
- `GET /api/backups`
- `GET /api/backups/{filename}`
- `GET /api/logs`
