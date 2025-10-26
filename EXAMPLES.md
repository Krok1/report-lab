# Przykladowe komendy

To zapis polecen, ktorych uzylem podczas przygotowan do prezentacji. Pamietaj, aby testowac tylko hosty, na ktore masz zgode.

## Skan jednego hosta

```bash
python3 src/main.py --host github.com --port 443 --html reports/github.html
```

Ta komenda generuje prosta tabele HTML, ktora pokazuje podstawowe parametry

## Lista hostow z pliku JSON

```bash
python3 src/main.py --targets config/targets.json --csv reports/list.csv --html reports/list.html
```

Plik `config/targets.json` powinien zawierac wpisy w formacie `"host:port"`

## Tryb verbose do debugowania

```bash
python3 src/main.py --host wrong.host.badssl.com --port 443 --html reports/debug.html --verbose
```

Logi na standardowym wyjsciu pokazuja kolejne kroki handshake'u i pomagaja dopisac komentarz w raporcie

## Tryb cichy do zadan cyklicznych

```bash
python3 src/main.py --targets config/targets.json --csv /tmp/audit.csv --quiet
```

Kod wyjscia:

- `0` – skan zakonczony;
- `2` – brak poprawnych celow w konfiguracji;
- `3` – nieoczekiwany blad.

## Lokalne srodowisko z samopodpisanym certyfikatem

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /tmp/key.pem -out /tmp/cert.pem \
  -days 12 -subj "/CN=localhost"

openssl s_server -accept 8553 -cert /tmp/cert.pem -key /tmp/key.pem -www
```

W drugim terminalu:

```bash
python3 src/main.py --host localhost --port 8553 --html reports/bad-local.html
```
