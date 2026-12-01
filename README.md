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
- Konto administratora i sesja logowania.
- Flota urządzeń: dodawanie, test połączenia, skanowanie sieci, usuwanie i odczyt statusu.
- RouterOS 7 przez REST API (HTTPS/HTTP); SNMP v1/v2c/v3 do odczytu podstawowych informacji.
- SNMPv3: poziomy noAuthNoPriv/authNoPriv/authPriv, algorytmy uwierzytelniania i szyfrowania; dane SNMPv3 są szyfrowane w bazie.
- Odczyt zasobów, wersji RouterOS, interfejsów, VLAN, bridge, adresacji IP, tras, ARP, DHCP leases i wybranych usług.
- Włączanie/wyłączanie interfejsów oraz odczyt i podstawowe dodawanie/usuwanie reguł firewall.
- Podstawowe operacje CRUD dla interfejsów VLAN i bridge: tworzenie/usuwanie VLAN, tworzenie/usuwanie bridge oraz dodawanie/usuwanie portów bridge.
- Automatyczny monitoring floty co 60 sekund w tle; historia CPU/RAM/temperatury dla urządzeń RouterOS (do 120 ostatnich próbek na urządzenie).
- Podstawowy audyt usług RouterOS i reguł firewall.
- Sprawdzanie aktualizacji RouterOS i ręcznie potwierdzana instalacja przez REST API.
- Komendy odczytowe z ograniczonej listy szablonów.
- Eksport konfiguracji do RSC, lista backupów i pobieranie kopii.
- Dziennik operacji wykonywanych w panelu.

## Bezpieczeństwo i dane

- Hasła konta są przechowywane jako skróty bcrypt.
- Hasła dostępowe do urządzeń są szyfrowane AES-256-GCM.
- Klucz szyfrowania jest generowany przy pierwszym uruchomieniu i zapisywany jako `/app/data/app.key` z uprawnieniami 0600.
- Baza SQLite, klucz szyfrowania i kopie konfiguracji znajdują się w trwałym katalogu danych `/app/data`.
- **Nie usuwaj wolumenu `mikrotik_central_data` przy aktualizacji.** Utrata `app.key` uniemożliwi odszyfrowanie zapisanych haseł urządzeń.
- Opcja pominięcia weryfikacji certyfikatu TLS jest przeznaczona wyłącznie dla urządzeń z certyfikatem self-signed w zaufanej sieci.

Przed wystawieniem panelu poza zaufaną sieć umieść go za HTTPS reverse proxy. Sesje bieżącej wersji są przechowywane w pamięci procesu i wygasają po restarcie.

## Ograniczenia obecnego wydania

- SNMP służy do odczytu podstawowych parametrów; nie zapewnia zarządzania konfiguracją RouterOS. Operacje aktualizacji, restartu, firewall i zmiany konfiguracji wymagają REST API.
- Edycja VLAN, bridge, DHCP, routingu, VPN i pełna edycja reguł firewall nie jest jeszcze kompletna.
- Monitoring tła odświeża status floty co 60 sekund; SNMP zapisuje dostępność i podstawową identyfikację, natomiast historia CPU/RAM/temperatury wymaga REST API.
- Brakuje jeszcze topologii sieci, syslog na żywo, powiadomień, zaawansowanego RBAC i kolejki operacji dla wielu urządzeń.
- Backup jest eksportem konfiguracji; automatyczne odtwarzanie kopii nie jest obecnie dostępne.

Nie traktuj funkcji oznaczonych powyżej jako ograniczonych jako pełnego systemu NMS.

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
- `POST/DELETE /api/devices/{id}/vlan`
- `POST/DELETE /api/devices/{id}/bridge`
- `POST/DELETE /api/devices/{id}/bridge/port`
- `GET /api/devices/{id}/security`
- `POST /api/devices/{id}/command`
- `POST /api/devices/{id}/backup`
- `POST /api/devices/{id}/update/check`
- `POST /api/devices/{id}/update/install`
- `POST /api/devices/{id}/restart`
- `GET /api/backups`
- `GET /api/backups/{filename}`
- `GET /api/logs`
