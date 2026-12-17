# Ideen – nicht Teil von v0.1

Sammlung möglicher späterer Projekte und Erweiterungen. Keine Roadmap: Über
jede Idee wird erst nach v0.1 einzeln entschieden. Verbindlich ist nur
`PLAN.md`.

Für alle Ideen gilt derselbe Rahmen wie für pqc-check: nur selbst
geschriebener Code, lokale Testumgebungen, synthetische Daten, öffentliche
Dokumentation, keine Daten oder Systeme Dritter.

## Erweiterungen von pqc-check

| Idee | Zweck | Notiz |
|---|---|---|
| TLS-Unterstützung | Was ein bestimmter Anwendungsclient tatsächlich aushandelt, mit Beleg | Jeder Client protokolliert anders: zunächst genau ein Client (z. B. curl oder OpenSSL). |
| CBOM-Export | Befunde in ein standardisiertes Inventarformat (CycloneDX CBOM) überführen | Exportfunktion, kein eigenes Produkt. Mehrwert: gemessene Nutzung mit Beleg statt statischer Analyse. Spezifikation vor Umsetzung prüfen. |
| KI-Auswertung | Belegte Befunde erklären, Prioritäten vorschlagen | Optionaler Aufsatz; Klassifizierung bleibt deterministisch und prüfbar. |
| Dual-Stack-Labor | IPv6 im Lab messen, nicht nur im Parser testen (`target.connected_ip`, Adresswechsel IPv6 → IPv4) | In 0.1.2 nur synthetische Parser-Tests; Docker-Netz mit IPv6 hängt von der lokalen Docker-Konfiguration ab. |
| Aluco-Anzeige | Ergebnisse in einer bestehenden Oberfläche darstellen | Integration, sobald der Nutzen feststeht. |
| Lab-Ansicht auf rene404 | Laborergebnisse im Browser ansehen: Matrix Client × Szenario, je Zelle Ergebnis und Belegzeilen | **Phase A (begonnen 2026-12-04, Branch in rene404):** nur die 52 freigegebenen Lab-Berichte (synthetisch), statisch eingebunden, keine Eingabe. Die Seite misst nichts und stuft nichts selbst ein; sie zeigt nur, was im Bericht steht. Online erst, wenn das Repo öffentlich ist (Links auf Rohlogs). **Phase B:** eigenen Bericht einfügen, nur im Browser verarbeitet (kein Upload, kein Speichern). Vorbedingungen in pqc-check: Feld `schema_version` im Bericht und `--redact` (Hosts, IPs, Benutzer ersetzen). |

## Eigenständige Projekte

| Idee | Zweck | Notiz |
|---|---|---|
| `crypto-inventory` | Kryptografische Abhängigkeiten und beobachtete Nutzung zusammenführen | Ursprünglich auch als Code-/Konfigurationsscanner gedacht. Abgrenzung zu bestehenden Inventar-Werkzeugen vorher klären; Eingrenzung auf „gemessene Nutzung vieler Ziele“ möglich. |
| `pqc-hybrid-tls-demo` | Klassischen und hybriden TLS-Aufbau vergleichen | Kleines Lernprojekt. |
| `pqc-schema-lint` | Mögliche Größenprobleme bei Schlüsseln, Signaturen und Zertifikaten aufzeigen (z. B. Feldlängen in Schemas) | Spätere Idee. |

## Begleitmaterial

| Idee | Zweck | Notiz |
|---|---|---|
| Artikel „Unterstützt ist nicht verwendet“ | Vorgehen und Laborbefunde erklären | Siehe `PLAN.md`, Abschnitt Artikel. |
| HSM-Fragebogen | Herstellerinformationen zu PQC strukturiert erheben | Nur aus öffentlichen Informationen. |
