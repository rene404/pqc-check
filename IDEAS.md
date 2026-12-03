# Ideen – nicht Teil von v0.1

Sammlung möglicher späterer Projekte und Erweiterungen. Keine Roadmap: Über
jede Idee wird erst nach v0.1 einzeln entschieden. Verbindlich ist nur
`PLAN.md`.

Für alle Ideen gilt derselbe Rahmen wie für pqc-check: nur selbst
geschriebener Code, lokale Testumgebungen, synthetische Daten, öffentliche
Dokumentation, kein Bezug zum Arbeitgeber. Vor einer Veröffentlichung
Nebenbeschäftigung/Konkurrenzklausel klären.

## Erweiterungen von pqc-check

| Idee | Zweck | Notiz |
|---|---|---|
| TLS-Unterstützung | Was ein bestimmter Anwendungsclient tatsächlich aushandelt, mit Beleg | Jeder Client protokolliert anders: zunächst genau ein Client (z. B. curl oder OpenSSL). |
| CBOM-Export | Befunde in ein standardisiertes Inventarformat (CycloneDX CBOM) überführen | Exportfunktion, kein eigenes Produkt. Mehrwert: gemessene Nutzung mit Beleg statt statischer Analyse. Spezifikation vor Umsetzung prüfen. |
| KI-Auswertung | Belegte Befunde erklären, Prioritäten vorschlagen | Optionaler Aufsatz; Klassifizierung bleibt deterministisch und prüfbar. |
| Aluco-Anzeige | Ergebnisse in einer bestehenden Oberfläche darstellen | Integration, sobald der Nutzen feststeht. |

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
| HSM-Fragebogen | Herstellerinformationen zu PQC strukturiert erheben | Nur aus öffentlichen Informationen; Nähe zum Arbeitsfeld vor Veröffentlichung klären. |
