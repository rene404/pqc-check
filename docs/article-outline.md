# Artikel – Gliederung (Entwurf)

**„Unterstützt ist nicht verwendet: Was dein SSH-Client wirklich aushandelt“**

Status: Gliederung. Jede Aussage verweist auf einen Beleg: Labor-Szenario
(`lab/runs/client-<version>/<nn>-…`), Quellcode-Stelle oder Manpage. Punkte
mit **[offen]** sind noch nicht im Labor belegt und dürfen erst nach einer
Messung in den Text.

Zielgruppe: Admins und Security-Verantwortliche, die SSH betreiben und
„PQC-ready“ prüfen sollen. Umfang: ca. 1.500–2.000 Wörter, 2–3 Logauszüge,
eine Ergebnistabelle.

## 1. Aufhänger (kurz)

- „Store now, decrypt later“: aufgezeichneter Verkehr kann später
  entschlüsselt werden. Relevant ist deshalb der **Schlüsselaustausch** heute.
- OpenSSH ist weit: ML-KEM-Hybrid unterstützt ab 9.9, Standard ab 10.0
  (Release Notes 9.9 / 10.0); hybride ML-DSA-Host-Keys ab 10.6 aktiv
  (Release Notes 10.6).
- Frage des Artikels: Heißt „Server kann PQ“ auch „meine Verbindung nutzt PQ“?

## 2. Wie SSH aushandelt (Grundlage)

- Client und Server schicken Listen; gewählt wird der **erste Eintrag der
  Client-Liste**, den auch der Server kann. Der Client entscheidet.
- Was in die Client-Liste kommt, bestimmen Version (Standardliste in
  `myproposal.h`), Konfiguration (`KexAlgorithms`, `HostKeyAlgorithms`) und
  beim Host-Key zusätzlich die known_hosts (`order_hostkeyalgs()`,
  sshconnect2.c).
- „Ausgewählt“ heißt noch nicht „verwendet“: erst `SSH2_MSG_NEWKEYS` gesendet
  **und** empfangen. Der Host-Key wird **vorher** geprüft (kexgen.c:171 vor
  237).

## 3. Das Labor (kurz, Vertrauen schaffen)

- Docker, OpenSSH aus dem Quellcode mit geprüfter Prüfsumme; Server 10.6p2,
  Clients 10.6p2 und 9.9p2 sowie die Pakete von Ubuntu 22.04 (8.9p1) und
  24.04 (9.6p1); 15 Szenarien plus ein Multiplexing-Experiment; Rohlogs im Repo.
- Gemessen wird mit dem echten `ssh -vv`, keine eigene SSH-Implementierung.

## 4. Befunde (Kern, je ein Absatz + Beleg)

| # | Befund | Beleg |
|---|---|---|
| 4.1 | Aktueller Client, Standardeinstellungen: ML-KEM-Hybrid. Der gute Normalfall. | 10.6p2/01: `kex: algorithm: mlkem768x25519-sha256` |
| 4.2 | Ein Jahr älterer Client, gleicher Server: **sntrup761** statt ML-KEM – auch hybrid, aber ein anderes Verfahren. Die Version entscheidet mit. | 9.9p2/01; Standardliste 9.9p2 beginnt mit sntrup (`myproposal.h`) |
| 4.3 | Eine „Härtungs“-Zeile `KexAlgorithms curve25519-sha256` macht die Verbindung klassisch – **ohne Warnung**, weil OpenSSH nur warnt, wenn `KexAlgorithms` nicht gesetzt ist. | 10.6p2/02 (Warnung) vs. 03 (keine); `sshconnect.c:1660–1665` |
| 4.4 | Nur-PQ gegen einen klassischen Server: kein Verbindungsaufbau. Gut zu wissen vor einer Umstellung. | 04: `kex: algorithm: (no match)`, `Unable to negotiate …` |
| 4.5 | Host-Key: Der Server hat einen ML-DSA-Schlüssel, trotzdem authentifiziert er sich mit **Ed25519** – `ssh-mldsa44-ed25519` steht in der Standardliste ganz hinten. | 10.6p2/01 vs. 11; `myproposal.h` |
| 4.6 | ML-DSA wird verwendet, wenn known_hosts nur diesen Typ kennt. known_hosts steuert die Algorithmuswahl. | 10.6p2/11; `order_hostkeyalgs()` |
| 4.7 | Älterer Client und ML-DSA-only known_hosts: Abbruch ohne Begründungszeile (`parse error` nur im Debug-Log). | 9.9p2/11 |
| 4.8 | Abgelehnter Host-Key: Der Algorithmus steht im Log, verwendet wurde er nie. | 06/07: `kex: algorithm` vorhanden, kein NEWKEYS |
| 4.9 | ML-DSA mit `HostKeyAlgorithms ^…` bevorzugen: klappt, wenn der ML-DSA-Key bekannt ist – kennt known_hosts nur Ed25519, kommt **„REMOTE HOST IDENTIFICATION HAS CHANGED!“**. Bei `^` sortiert der Client nicht nach known_hosts um. | 10.6p2/12 vs. 13; sshconnect2.c:238–241, hostfile.c:343 |
| 4.10 | Sitzungen über eine bestehende ControlMaster-Verbindung erben deren Schlüsselaustausch – auch wenn er klassisch ist und die Sitzung selbst anders konfiguriert wäre. | `lab/runs/client-*/experiment-mux/`: Master `curve25519-sha256`, Sitzung ohne `kex:`-Zeile |
| 4.11 | Ubuntu 22.04 (LTS, OpenSSH 8.9p1) handelt mit Standardeinstellungen **klassisch** aus, obwohl sntrup in seiner Liste steht und der Server ML-KEM und sntrup kann; Ubuntu 24.04 (9.6p1) nimmt sntrup. Die Distribution entscheidet mit. | ubuntu-22.04/01 vs. ubuntu-24.04/01; `ssh-G.txt` (sntrup an 6. Stelle) |
| 4.12 | Eine PQ-only-Konfiguration mit `mlkem768x25519-sha256` legt ältere Clients schon beim Lesen der Konfiguration lahm (`Bad SSH2 KexAlgorithms`). | `runs/client-ubuntu-*/experiment-pq-only-config/` |

Ergebnistabelle wie im README („Why“), ergänzt um 4.3 und 4.5.

## 5. Selbst prüfen

- Minimal: `ssh -vv host 2>&1 | grep -E 'kex: (algorithm|host key algorithm)|NEWKEYS'`
  – mit Hinweis, dass eine bestehende ControlMaster-Verbindung keinen neuen
  Schlüsselaustausch macht (deshalb `-o ControlPath=none`).
- pqc-check: gleiche Messung, aber ohne Seiteneffekte (known_hosts-Kopie,
  keine Anmeldedaten, kein Fork), mit Belegzeilen und JSON.

## 6. Was tun

- Client aktualisieren; die Standardliste ist der größte Hebel (4.1/4.2).
- `KexAlgorithms` nicht ersetzen, sondern ergänzen oder umsortieren:
  `+`, `-`, `^` am Listenanfang (ssh_config(5), 9.9p2 und 10.6p2).
- Hybride Host-Keys: auf dem Server erzeugen (`ssh-keygen -A` erzeugt sie in
  10.6). **Erst den ML-DSA-Key in known_hosts aufnehmen, dann bevorzugen**
  (`HostKeyAlgorithms ^ssh-mldsa44-ed25519`); sonst Fehlalarm (4.9).
- Nach einer Konfigurationsänderung bestehende ControlMaster-Verbindungen
  schließen (`ssh -O exit host`); sonst gilt der alte Schlüsselaustausch
  weiter (4.10).

## 7. Grenzen (ehrlich, kurz)

- Benutzer-Authentifizierung nicht bewertet.
- Eine Verbindung, ein Zeitpunkt; Load Balancer.
- Debug-Log ist keine stabile Schnittstelle.
- „Hybrid PQ“ beschreibt den ausgehandelten Algorithmus dieser Verbindung,
  nicht die Sicherheit des ganzen Systems.
- 2035 ist ein Migrationsziel, keine Prognose für Quantencomputer.

## Vor dem Schreiben

- [x] Szenarien 12/13 (`HostKeyAlgorithms ^ssh-mldsa44-ed25519`) gemessen
- [x] Experiment ControlMaster mit klassischem Master gemessen
- [ ] Release-Notes-Zitate (9.9, 10.0, 10.1, 10.6) wörtlich prüfen
- [ ] Ort der Veröffentlichung festlegen
