# rook

Ein kleines Recon-Toolkit in Go, das ich zum Lernen von Go und Web-/Infra-Scanning gebaut habe.
Nur gegen Systeme einsetzen, die dir gehören oder für die du eine ausdrückliche Testfreigabe hast.

## Status
- `dirs`: Directory-Fuzzing mit Threads, Timeout und Statuscode-Filter. Funktioniert.
- `subs`: Subdomain-Enumeration über DNS. Funktioniert.
- `scan`: Portscan. In Arbeit, bisher nur Host-Auflösung.
- `brute`: Nur Argument-Parsing, noch keine Login-Tests implementiert.

## Nutzung
    go build -o rook .
    rook dirs -u https://example.com -L wordlist.txt [-t 32] [-f 403,500]
    rook subs -d example.com -L subs.txt [-t 32]
