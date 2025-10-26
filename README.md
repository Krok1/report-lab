# TLS Homework Checker

To jest moj projekt semestralny z laboratorium "Applied Cryptography". Chcialem zrozumiec krok po kroku handshake TLS i sposob pobierania certyfikatow bez korzystania z duzych gotowych narzedzi. Kod powstal z notatek z wykladow, dokumentacji i wielu prob i bledow, wiec nie traktuj go jako produkcyjnego rozwiazania.

## Dlaczego to napisalem

- Musialem pokazac skrypt, ktory laczy sie z serwerami HTTPS i ocenia ich konfiguracje.
- Chcialem po cwiczyc parsowanie certyfikatow i proste punktowanie wynikow.
- Kolega z labu potrzebowal HTML do finalnego raportu, wiec dopisalem prosta generacje tabeli.

## Co obecnie dziala

- Polaczenie z pojedynczym hostem albo lista hostow z `config/targets.json`.
- test handshake dla TLS 1.3 i TLS 1.2 (tylko sprawdzenie czy sie udaje).
- Pobranie danych certyfikatu (nazwa, wystawca, data wygasniecia itd.).
- Ocena serwera od A do F wedlug prostych odejmowanych punktow.
- Zapis wynikow do CSV i HTML. PDF dziala tylkowtedy, gdy sa zainstalowane dodatkowe narzedzia i czasem mimo to wypada.

## Jak uruchamiam skrypt (wersja demo)

```bash
# pojedynczy host
python3 src/main.py --host example.com --port 443 --html reports/example.html

# konfiguracja z pliku
python3 src/main.py --targets config/targets.json --csv reports/out.csv --html reports/out.html
```

Notatki:
- Python 3.10+ wystarcza do podstawowego dzialania.
- Zeby miec ladniejsze informacje o certyfikacie, potrzebny jest program `openssl`.
- Eksport PDF najpierw probuje `wkhtmltopdf`, potem `reportlab`, ale traktuje to jako dodatek.

## Sciagawka z oceniania

- minus 40 punktow, gdy handshake TLS 1.3 sie nie udaje;
- minus 20 punktow za brak TLS 1.2 (tak, wynik moze zejsc ponizej zera);
- minus 50 punktow, gdy certyfikat wygasa w ciagu dwoch tygodni;
- minus 20 punktow, gdy certyfikat wygasa w ciagu miesiaca;
- minus 20 punktow za algorytm SHA1 albo MD5;
- minus 20 punktow, gdy klucz ma mniej niz 2048 bitow (RSA) lub 256 bitow (EC).

Ocena koncowa:

| Wynik | Ocena |
|-------|-------|
| 90-100 | A |
| 80-89 | B |
| 70-79 | C |
| 60-69 | D |
| < 60 | F |

## Kilka ostrzezen

- Skanuj tylko hosty, na ktore masz zgode. Projekt oceniano jako zadanie z bezpieczenstwa defensywnego.
- Obsluga bledow jest w stylu "wystarczy na labach". Nietypowe problemy sieciowe nadal potrafia przerwac dzialanie.
- Logger zostawilem, zeby latwiej debugowac, ale w kodzie jest sporo TODO.

## Pliki, ktore ciagle zmieniam

- `src/main.py` – parsowanie argumentow i orkiestracja.
- `src/tls_audit/core.py` – czesc sieciowa i handshake.
- `src/tls_audit/cert.py` – pomoc przy parsowaniu certyfikatow (duzo odwrotnie analizowane).
- `src/tls_audit/eval.py` – zasady oceniania zapisane w kodzie.
- `src/tls_audit/html.py` – generowanie tabeli do raportu.

Po wiecej szczegolow o strukturze zajrzyj do `PROJECT_STRUCTURE.md` (to wlasciwie moja sciagawka).

## Co chcialbym jeszcze poprawic

- Bardziej przyjazne komunikaty, gdy host nie odpowiada albo blokuje polaczenia.
- Porzadne sprzatniecie szablonu HTML (aktualnie mnostwo inline CSS).
- Testy, ktore nie zakladaja aktywnego polaczenia z internetem.
- Moze kiedys prostsze podejscie do PDF.

## Licencja i podziekowania

Licencja MIT, bo wiekszosc grupy taka wybrala i daje spora swobode. Jesli rozbudujesz projekt, wspomnij prosze oryginal, ale nie mam wymagan.

Powodzenia! Jesli cos sie posypie, pewnie testowalem wszystko noc przed oddaniem.
