# Changelog

## Niewydane

### Interfejs
- Ciemny motyw jest domyślny. Wybór jasnego motywu przyciskiem jest nadal zapamiętywany.
- Paski postępu przy limitach domeny, na liście domen i przy zajętości skrzynek: niebieskie, od 55% bursztynowe, od 90% czerwone (progi z `quota_level_med_pct` i `quota_level_high_pct`). Wypełniają się po otwarciu strony.
- Aktywność i opcje w formularzach mają przełączniki, na telefonie widoczne w każdym wierszu.
- Po przełączeniu lub zapisie lista zostaje w tym samym miejscu, bez przeskoku na górę.

## 0.1.4

### Interfejs
- Spokojniejszy wygląd: bez kolorowych pasków z boku, zaokrąglonych paneli, pigułek i miętowych podświetleń. Tabele leżą wprost na stronie, zamiast zieleni jest grafitowy nagłówek, a przyciski i linki są niebieskie.
- Aktywność adresu to pole wyboru, a czerwień oznacza tylko błąd, usuwanie albo prawie pełną skrzynkę.

## 0.1.3

### Interfejs
- Wraca układ z menu po lewej i listą wirtualną: osobne tabele domen aliasowych, aliasów i skrzynek, z przyciskami i przełącznikiem aktywności w wierszu oraz datą zmiany.
- Tabele są zwarte, jeden wiersz na adres i na domenę, bez kart z liczbami. Na jednej stronie listy mieści się do 100 adresów.
- Nowe kolory: zielony akcent, białe panele na jasnym tle, przełączniki aktywności i kolorowe paski zajętości, w jasnym i ciemnym motywie.
- Telefon: przyciski są w wierszu adresu, nagłówek zajmuje jeden rząd.
- Usunięty wygląd „Rejestr” i przełącznik wyglądu.

## 0.1.2

### Interfejs
- Nowy wygląd „Rejestr”: skrzynki i aliasy domeny na jednej liście z informacją, dokąd trafia poczta, edycja w wierszu, filtr adresów wymagających uwagi i prostszy panel użytkownika.
- Dotychczasowy wygląd jest dostępny pod linkiem „Widok klasyczny” w nagłówku. Wybór zapisuje się w przeglądarce.
- Telefon: lista domen mieści się na ekranie, a menu ma przełącznik wyglądu i wybór języka (także w widoku klasycznym).

## 0.1.1

### Bezpieczeństwo
- Fetchmail: pola wpisu są sprawdzane przed zapisem, więc nie da się nimi dopisać opcji (np. `mda`) do konfiguracji generowanej przez `fetchmail.pl`. Login, folder i skrzynka nie mogą zawierać cudzysłowów, apostrofów ani odwrotnych ukośników, a hasło apostrofu. Istniejące wpisy nie są zmieniane, trzeba je przejrzeć ręcznie.
- Rspamd DKIM: administrator domeny może generować, odłączać i usuwać klucze tylko przy `dkim_all_admins = true`. Podłączanie istniejącego klucza jest dostępne tylko dla globalnego administratora.
- Rspamd DKIM: usunięcie klucza nie kasuje pliku, którego używa inna domena.
- Reset hasła wylogowuje wszystkie sesje konta i unieważnia rozpoczęte logowania 2FA.
- 2FA: limit błędnych kodów na konto (`login_attempts` w ciągu 30 minut), każdy kod działa tylko raz. Dodanie wyjątku IP wymaga bieżącego hasła.
- Logowanie: dodatkowy limit nieudanych prób na adres IP (5 × `login_attempts`, IPv6 liczone po /64), niezależnie od loginu. Nie dotyczy adresu loopback, więc za nginx trzeba ustawić `trusted_proxies`.
- Nieudane logowania trafiają do logu usługi (`login failed`, adres IP, login), co pozwala użyć fail2ban. Dziennik zmian zapisuje też pobranie kopii, zmiany 2FA i hasła aplikacji.
- Aliasy: cel bez `@` musi być nazwą konta lokalnego; `"|polecenie"` w cudzysłowie jest odrzucane. Odpowiedź nie zdradza już istnienia aliasów w obcych domenach.
- Odpowiedzi API mają `Cache-Control: no-store`, a szczegóły błędów konfiguracji i poleceń są tylko w logu usługi.
- Czas logowania jest zbliżony dla kont istniejących, wyłączonych i nieistniejących; liczenie skrótów nie blokuje obsługi innych żądań.
- `hsts_include_subdomains` pozwala wyłączyć HSTS dla subdomen (domyślnie bez zmian).
- Zależności: lettre 0.11.27, serde_json, url i cookie z poprawkami bezpieczeństwa, `trust-dns` zastąpione przez `hickory-resolver`. Paczka .deb jest budowana z wersji zapisanych w `Cargo.lock`.
- Katalog `.dev/` nie jest już śledzony przez Git.

## 0.1.0

Logika dopasowana do PostfixAdmin 4.0.5 / master, przygotowanie do pracy produkcyjnej.

### Zgodność z PostfixAdmin
- Limity domen: `-1` = wyłączone, `0` = bez limitu (wcześniej `-1` przy aliasach znaczyło „bez limitu”); licznik aliasów nie obejmuje aliasów skrzynek.
- Quota skrzynek liczona jak `check_quota()`/`allowed_quota()`; formularz pokazuje dozwolone maksimum. Wyłączona funkcja quota nie nadpisuje już quota skrzynek zerem.
- `alias_control`/`alias_control_admin` dotyczą wyłącznie aliasów skrzynek (przekierowań); wcześniej blokowały tworzenie wszystkich aliasów.
- Alias nie może wskazywać na siebie; dozwolone konta lokalne (`root`) i `@domena` dla catch-all; listy administratora pomijają aliasy skrzynek.
- Edycja skrzynki zawsze synchronizuje aktywność aliasu skrzynki; edycja częściowa nie resetuje pól (SMTP, telefon, e-mail).
- Edycja domeny bez podanych limitów zachowuje dotychczasowe wartości (wcześniej przywracała domyślne).
- Domena: walidacja `password_expiry` (0–36500), konflikt z `vacation_domain`, usuwanie w transakcji.
- Administrator domeny widzi tylko aktywne domeny bez backup MX (`list_domains_for_admin`).
- Administratorzy: zachowanie listy domen superadmina, ochrona przed odebraniem sobie uprawnień.
- Autoresponder: „Wracam” dezaktywuje zamiast usuwać, czyszczenie `vacation_notification`, godziny od/do, `vacation_choice_of_reply`.
- Fetchmail: hasło źródłowe zapisywane base64, jak oczekuje `fetchmail.pl`.
- `recipient_delimiter` traktowany jako zbiór znaków; status POP/IMAP jak w `gen_show_status()`.
- `edit_mailbox_name`: użytkownik skrzynki może zmienić własną nazwę (globalnie lub dla listy domen).
- Nowe akcje: przełączanie aktywności (domeny, skrzynki, aliasy, domeny aliasowe, administratorzy), przekierowania skrzynki, wyszukiwanie globalne i w domenie, stronicowanie, filtr aktywności aliasów, dziennik ze stronicowaniem.

### Instalacja i utrzymanie
- `--init-schema [--dry-run]` (odpowiednik `setup.php`/`upgrade.php`), `--create-superadmin`, `--integrity-check`, `--refresh-dns`, `--help`.
- Baza developerska tworzona tym samym kodem co produkcyjny schemat.

### Bezpieczeństwo
- `trusted_proxies` – poprawny adres klienta za reverse proxy (limit logowań, wyjątki TOTP).
- Rewalidacja sesji, wylogowanie innych sesji po zmianie hasła, czyszczenie pamięci sesji/limitów, opcjonalny HSTS.
- Logowanie z automatycznym rozpoznaniem konta (administrator, następnie skrzynka).
- Wiadomość powitalna wysyłana w tle, limit czasu SMTP 15 s.

### Poprawki
- PostgreSQL: logowanie i listy nie działały (`CAST(boolean AS BIGINT)`, sumy `NUMERIC`, parametry `timestamp`).
- MySQL/PostgreSQL: sumy quota rzutowane na liczbę całkowitą.

### Interfejs
- Nowy interfejs: adresy URL widoków (odświeżenie/zakładki/przycisk wstecz), lista wirtualna domeny, wyszukiwarka, stronicowanie, formularze z potwierdzeniem hasła i generatorem, błędy wyświetlane w oknie formularza, widok na telefonie, panel użytkownika (przekierowania, autoresponder, nazwa, 2FA).
- Teksty źródłowe po angielsku, kompletne tłumaczenie polskie (łącznie z komunikatami API).

## 0.0.3
- Alias status is shown as a simple `Alias` badge; catch-all aliases follow PostfixAdmin semantics (`*` in the form, `@domain` in the database), including edit/delete compatibility and catch-all domain forwarding to `@target-domain`.

- Fixed MySQL/MariaDB `TEXT`/`LONGTEXT` decoding through `sqlx::Any`; alias destinations from PostfixAdmin (`alias.goto`) now render from the real database value instead of falling back to an empty string.
- Alias destination listing now normalizes `goto` through the database dialect so targets render consistently on MySQL/MariaDB, PostgreSQL and SQLite.
- Static release validation no longer hard-codes the application or Rust version; it validates semantic versioning and Cargo/toolchain consistency instead.

- Domain workspace now separates user aliases from technical/default aliases instead of mixing them in one table.
- Alias tables keep the PostfixAdmin-RS data model (address, destination, description, delivery status, active state and actions) while using a clearer full-width layout inspired by classic PostfixAdmin.
- Mailbox self-alias rows are hidden from the domain alias sections so mailbox-managed routing does not clutter the alias view.
- Technical alias edit/delete controls follow the existing `special_alias_control` and global-admin permissions.
- Release version bumped to 0.0.3.

## 0.0.2

- Mailbox and alias creation in a selected domain now accepts only the local part; the domain is read-only.
- Admin Vacation UI now searches/selects an existing mailbox and uses the same editor as a mailbox user.
- Vacation save/delete now synchronizes the PostfixAdmin autoreply transport address in `alias.goto`, so the mail transport actually receives the vacation copy.
- Vacation transport destinations are hidden from alias UI and do not affect alias delivery-status badges.
- Mailbox users can edit only alias destinations, Store & Forward, and Active; the backend also preserves protected fields on crafted requests.
- Default technical aliases (`abuse`, `hostmaster`, `postmaster`, `webmaster`, according to config keys) are shown separately from user aliases.
- Rspamd DKIM filesystem failures now report the operation and exact path instead of a generic I/O error.
- Debian package includes a one-time Rspamd DKIM permission helper using a dedicated shared group; private keys stay non-world-readable.
- Release version bumped to 0.0.2.
