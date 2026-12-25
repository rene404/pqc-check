# pqc-check – Plan v0.1 (nur SSH)

Stand: 2026-12-03. Status: **v0.1.1 veröffentlicht (Tag `v0.1.1`, Repo
privat).** Labor mit 15 Szenarien (Server 10.6p2, Clients 10.6p2 und 9.9p2
aus dem Quellcode, Ubuntu 22.04 und 24.04 als Distributionspakete),
52 freigegebene erwartete Berichte, Parser und CLI geprüft (offline und live
im Labor). Offen: Artikel, Öffentlichstellen des Repos.

## Zweck

Für ein definiertes Clientprofil nachweisen, welche Kryptografie eine konkrete
SSH-Verbindung tatsächlich verwendet, und die Beobachtung reproduzierbar für
Vergleiche und ein späteres Krypto-Inventar festhalten.

Kernaussage: **Unterstützt ist nicht verwendet.**

## Abgrenzung

- `ssh-audit`: eigene SSH-Implementierung; zeigt, was der **Server anbietet**
  (KEX, Host-Key, Cipher, MAC, Policies, JSON). Ignoriert den OpenSSH-Client
  des Nutzers und dessen wirksame Konfiguration.
- `testssl.sh`: TLS; arbeitet mit wählbaren OpenSSL-/LibreSSL-Binaries, nicht
  mit dem Anwendungsclient.
- `pqc-check`: misst mit dem **echten OpenSSH-Client und seiner wirksamen
  Konfiguration**, was eine konkrete neue Verbindung aushandelt, mit Beleg.

## Messung

Ohne eigene SSH-Implementierung. Beide Aufrufe erhalten identische Argumente.

```bash
ssh -G <ziel> <messoptionen> <profiloptionen>   # wirksame Konfiguration
timeout <T> ssh -vv <messoptionen> <profiloptionen> <ziel>
```

Messoptionen (fest, im Bericht ausgewiesen):

```
-N -T -n
-o ForkAfterAuthentication=no   # nie eine Sitzung im Hintergrund zurücklassen
-o ControlPath=none            # keine Wiederverwendung einer Master-Verbindung
-o ClearAllForwardings=yes
-o BatchMode=yes
-o PreferredAuthentications=none
-o PubkeyAuthentication=no -o PasswordAuthentication=no
-o KbdInteractiveAuthentication=no -o GSSAPIAuthentication=no
-o HostbasedAuthentication=no
-o IdentityAgent=none
-o PermitLocalCommand=no        # kein LocalCommand nach evtl. erfolgreicher none-Anmeldung
-o UpdateHostKeys=no            # keine Schreibzugriffe auf known_hosts
-o LogVerbose=*                 # Quelldatei und PID je Logzeile (ab 8.7), Zufallsname als argv[0] (ab 10.0): nur eigene Zeilen von ssh zählen
-o ConnectTimeout=<n>
```

**Keine Seiteneffekte:** pqc-check verändert keine Dateien des Nutzers. Die
known_hosts-Dateien des Profils werden pro Messung in eine frische temporäre
Datei kopiert und per `UserKnownHostsFile` übergeben (gleiches Vertrauen,
keine Schreibzugriffe, z. B. durch `accept-new`).

Hinweis im Bericht: „Gemessen wird eine neue Verbindung mit dem angegebenen
Clientprofil; bestehende SSH-Verbindungen werden nicht wiederverwendet.
Benutzer-Authentifizierung nicht bewertet; keine Schlüssel oder Passwörter
angeboten.“

### Host-Key-Modi

- `profile` (Default): Vertrauen wie konfiguriert (Kopie der known_hosts, s. o.).
  Ob ein unbekannter/geänderter Host-Key zum Abbruch **vor** NEWKEYS führt, hängt
  von der wirksamen `StrictHostKeyChecking`-Einstellung ab (`yes` bricht ab,
  `accept-new` akzeptiert unbekannte, `no` kann auch geänderte zulassen); der
  wirksame Wert steht im Bericht.
- `observe`: alle Vertrauensquellen isoliert, pro Messung frisch:
  `UserKnownHostsFile=<neue temp. Datei>`, `GlobalKnownHostsFile=/dev/null`,
  `KnownHostsCommand=none`, `VerifyHostKeyDNS=no`,
  `StrictHostKeyChecking=accept-new`. KEX kann abgeschlossen werden,
  `host_key.trust = not_verified_observe_mode`.

## Bericht (JSON + Tabelle)

| Feld | Bedeutung |
|---|---|
| `timestamp`, `target.host/port/resolved_ip` | Ziel und Zeitpunkt |
| `client.version`, `client.profile`, `client.effective_kexalgorithms` | aus `ssh -V`, `ssh -G` |
| `client.known_hosts_state` | Eintrag für Ziel vorhanden? welche Typen? (beeinflusst Host-Key-Wahl) |
| `client.proxy` | ProxyJump/ProxyCommand erkannt ⇒ `proxy_detected`, nicht vermessen |
| `server.banner` | Remote protocol version |
| `kex.algorithm` | ausgewählt (Log: `kex: algorithm:`), falls beobachtet |
| `kex.pq_class` | `hybrid_pq` / `classical` / `unknown` |
| `kex.completed` | `SSH2_MSG_NEWKEYS` gesendet **und** empfangen |
| `host_key.algorithm` | ausgewählt (Log: `kex: host key algorithm:`) |
| `host_key.pq_class` | `hybrid_pq` (z. B. `ssh-mldsa44-ed25519`) / `classical` / `unknown`; gilt für die Host-Authentifizierung **dieser** Verbindung |
| `host_key.trust` | `verified` / `unknown` / `changed` / `revoked` / `not_verified_observe_mode` |
| `client.strict_host_key_checking` | wirksamer Wert aus `ssh -G` |
| `user_auth` | `not_evaluated` |
| `events[]` | beobachtete Ereignisse, z. B. `kex_selected`, `newkeys_sent`, `newkeys_received`, `host_key_rejected`, `none_auth_accepted` |
| `termination.reason` | warum der Lauf endete: `no_kex_match`, `host_key_rejected`, `auth_denied`, `connect_failed`, `timeout` |
| `evidence` | relevante Logzeilen + Pfad zum Rohlog |

Algorithmus-Klasse und Vertrauen sind unabhängige Eigenschaften. Ereignisse und
Abbruchgrund ebenso: z. B. `events` enthält `none_auth_accepted`,
`termination.reason = timeout`.

## Testlabor (docker compose)

Client-Container mit **fest gepinnter** OpenSSH-Version; Server ebenfalls gepinnt.
Der Host-Client ist nur ein zusätzlicher Nutzungsmodus, kein Testgegenstand.

| # | Server | Clientprofil / Zustand | Erwartung |
|---|---|---|---|
| 1 | `lab-hybrid` (Default) | `default`, Host-Key bekannt | `mlkem768x25519-sha256`, completed |
| 2 | `lab-classic` (`KexAlgorithms curve25519-sha256`) | `default` | klassisch, completed |
| 3 | `lab-hybrid` | `classic-only` | klassisch, obwohl Server PQ kann |
| 4 | `lab-classic` | `pq-only` | `no_kex_match`, kein Algorithmus |
| 5 | nicht erreichbar | `default` | `connect_failed` |
| 6 | `lab-hybrid` | Host-Key unbekannt, Modus `profile`, `StrictHostKeyChecking=yes` | Algorithmus ausgewählt, **nicht** completed, `host_key_rejected` |
| 7 | `lab-hybrid` | Host-Key geändert, `StrictHostKeyChecking=yes` | wie 6, `trust = changed` |
| 8 | `lab-hybrid` | Host-Key unbekannt, Modus `observe` | completed, `not_verified_observe_mode` |
| 9 | `lab-hybrid` | bestehende ControlMaster-Verbindung | trotzdem neuer KEX im Log |
| 10 | `lab-none-auth` (akzeptiert `none`) | `default` | Ereignis `none_auth_accepted`, `termination.reason = timeout` |
| 11 | `lab-hybrid` | `mldsa-known` (nur ML-DSA-Host-Key bekannt) | Client 10.6p2: Host-Key-Algorithmus `ssh-mldsa44-ed25519`, completed; Client 9.9p2: kennt den Typ nicht, `host_key_rejected` |
| 12 | `lab-hybrid` | `mldsa-preferred` (`HostKeyAlgorithms ^ssh-mldsa44-ed25519`, alle Keys bekannt), nur Client 10.6p2 | `ssh-mldsa44-ed25519`, completed |
| 13 | `lab-hybrid` | wie 12, aber nur Ed25519-Key bekannt, nur Client 10.6p2 | `ssh-mldsa44-ed25519` ausgewählt, `trust = changed`, `host_key_rejected` (Fehlalarm, s. Erkenntnisse) |

Alle Labor-Server haben Host-Keys aller Typen, die `ssh-keygen -A` in 10.6
erzeugt (ed25519, ecdsa, rsa, mldsa44-ed25519).

Parser zusätzlich mit Log-Fixtures mehrerer OpenSSH-Versionen testen
(Debug-Ausgabe ist keine stabile Schnittstelle).

## Nächster Meilenstein

**Reproduzierbare Messläufe mit Rohlogs und dokumentierten Erwartungen.**

1. Gepinnte Client-/Server-Container und die Szenarien aufsetzen.
2. Pro Lauf Rohlog, Versionen, Argumente und `ssh -G`-Ausgabe ablegen.
3. Erwartungen einmal manuell gegen die Logs prüfen.
4. Daraus Parser-Fixtures und automatisierte Tests erstellen; erst dann Parser.

### Erkenntnisse aus dem Labor (10.6p2, Belege in `lab/README.md`)

- **PQ-Warnung ist kein verlässliches Signal:** Der Client warnt nur, wenn
  `KexAlgorithms` nicht vom Nutzer gesetzt ist (`sshconnect.c:1660`).
  Szenario 03 handelt klassisch aus, ohne Warnung. Klasse nur aus
  `kex: algorithm:` ableiten.
- **Timeout sieht im Log wie ein sauberes Ende aus:** Szenario 10 endet mit
  `debug1: Exit status 0`, obwohl `timeout` ssh beendet hat (Exit 124).
  `termination.reason` kommt vom Runner, nicht aus dem Log.
- **`ControlPath=none` fehlt in `ssh -G`** (`dump_cfg_string` überspringt
  ungesetzte Werte). Messoptionen im Bericht aus den Argumenten, nicht aus
  `ssh -G`.
- **`ssh -G`-Schlüssel je Version unterschiedlich geschrieben:** 9.9p2 gibt
  `canonicalizePermittedcnames` aus, 10.6p2 klein (bz4005). Case-insensitiv
  vergleichen; fehlende Schlüssel (z. B. `warnweakcrypto` vor 10.1) sind normal.
- **Client 9.9p2 handelt gegen denselben Server `sntrup761x25519-sha512` aus**,
  nicht ML-KEM (Standardliste beginnt mit sntrup). Ebenfalls hybrid_pq; die
  Klassifizierung braucht eine explizite Namensliste.
- **Auch bei Host-Keys gilt „unterstützt ist nicht verwendet“:** In 10.6p2
  steht `ssh-mldsa44-ed25519` an letzter Stelle der Standardliste
  (`myproposal.h`). Standard-Client gegen Standard-Server mit allen Host-Keys
  ergibt `ssh-ed25519`. ML-DSA nur, wenn known_hosts ausschließlich diesen
  Typ kennt (`order_hostkeyalgs()`, Szenario 11).
- **Belege für `host_key.trust`:** `verified` ⇐ `Host '…' is known and matches
  the … host key.` Ein Abbruch kann ohne eigene Meldung erfolgen: bei
  `BatchMode=yes` und `StrictHostKeyChecking=ask` nur `Host key verification
  failed.` (`confirm()`, sshconnect.c). Client 9.9p2 meldet unbekannte
  Schlüsseltypen in known_hosts als `parse error in hostkeys file`.

- **Befehle aus der Nutzer-Konfiguration laufen mit:** `Match exec` wird von
  jedem `ssh`-Aufruf ausgeführt, auch von `ssh -G` (readconf.c,
  `execute_in_shell`); pro Messung im Labor nachgezählt: dreimal.
  `KnownHostsCommand` läuft im Modus `profile` wie konfiguriert. pqc-check
  schreibt selbst keine Dateien, filtert die Konfiguration aber nicht; steht
  im README.

- **ML-DSA mit `^` bevorzugen kann einen falschen MITM-Alarm auslösen:**
  Umsortieren nach known_hosts nur, wenn `HostKeyAlgorithms` nicht gesetzt ist
  oder mit `+`/`-` beginnt (sshconnect2.c:238–241). Mit `^` wird ML-DSA
  ausgehandelt; kennt known_hosts nur den Ed25519-Key, meldet ssh
  `HOST_CHANGED` (hostfile.c:343). Hypothese vor der Messung war falsch
  (Szenario 13).
- **Multiplexing:** Eine Sitzung über einen bestehenden Master macht keinen
  eigenen Schlüsselaustausch (Experiment `lab/scripts/mux-experiment.sh`,
  beide Clients).

## Umsetzung

- Sprache: **Python** (nur Standardbibliothek). OpenSSH bleibt die eigentliche
  Messung; der Code orchestriert Prozesse, parst Logs, erzeugt Berichte.
- Fixtures sprachunabhängig: Rohdaten aus `lab/runs/` plus erwarteter
  JSON-Bericht je Lauf. Jedes Feld ist mit einer Logzeile belegt; der Autor
  prüft und gibt die Erwartungen frei, **bevor** der Parser entsteht.
- Parser-Regeln: Konfigurationsschlüssel normalisieren (case-insensitiv),
  Werte unverändert lassen. Optionale fehlende Felder akzeptieren, fehlende
  notwendige Belege ausdrücklich kennzeichnen. Bekannte PQ-Algorithmen
  explizit zuordnen, unbekannte Namen als `unknown`.

## Nicht in v0.1

TLS, Netzscans, Bewertung der Benutzer-Authentifizierung, Vermessung von
Proxy-Ketten, CBOM-Export (v0.2), KI-Auswertung.

## Rahmen

Nur selbst geschriebener Code, lokale Testserver, synthetische Daten und
öffentliche Dokumentation. Keine Daten, Systeme oder Interna Dritter.

## Artikel

„Unterstützt ist nicht verwendet: Was dein SSH-Client wirklich aushandelt“ –
Szenarien aus dem Labor, Belegzeilen, Grenzen der Methode (Benutzer-Auth
ungeprüft; Host-Authentifizierung ist nur dann post-quanten-sicher, wenn ein
hybrider Signaturalgorithmus wie `ssh-mldsa44-ed25519` (ab 10.6 standardmäßig
verfügbar, aber zuletzt bevorzugt) **ausgehandelt** wurde – Aussage immer pro
Verbindung, nicht pauschal für SSH; 2035 ist ein Migrationsziel, keine
Quantencomputer-Prognose).

## Danach

Keine feste Roadmap. Mögliche Erweiterungen und weitere Projekte stehen in
`IDEAS.md`; über jede wird nach v0.1 einzeln entschieden.
