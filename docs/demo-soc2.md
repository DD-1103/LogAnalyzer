# Demo for SOC 2 (about 10 minutes)

Before: start the app (VS 2026, **https**), sign in, and delete old test uploads. The first start
updates the database once and adds the new rules.

| # | Their feedback | Do this | Point at |
|---|---|---|---|
| 1 | "It can't detect SQL injection" | Upload `samples/web/iis.log`, open the SQL injection alert | **Why**: which parameter, how it breaks out of the query. **Did it work?** |
| 2 | "...and other attacks" | Rules page, filter *Web access* | 16 signature rules + 2 analysers: command injection, Log4Shell, SSRF, SSTI, web shells, CVEs ... |
| 3 | "Too basic, only rules" | Open **Incidents** | Alerts of one attacker joined into a case: risk score, ATT&CK stages, timeline, outcome |
| 4 | EZ tools / Chainsaw | Upload `samples/windows/evtxecmd.csv`, then `chainsaw-hunt.jsonl` | 24 failed logons, then the successful one; the tool's detections as alerts |
| 5 | Their own rules | Rules > New rule > **Import Sigma rules**, choose `samples/sigma/example-rules.yml` | Sigma, the format Chainsaw uses: they can bring their own rules |
| 6 | Any real `.evtx` | Upload it directly | Read without other tools (Windows only) |

## Numbers to quote

Other web attacks (22 classes, 153 held-out requests the rules were never written against): **27 % found before, 91 %
now**; false alarms on 63 deliberately tricky normal requests: 3 before, 4 now. Synthetic data.
SQL injection is covered by unit tests (29 attack forms found, 20 ordinary texts not flagged), not by this measurement.

## Honest limits, if they ask

- Access logs do not contain POST bodies: an injection sent in a form body is invisible to any log analyser.
- EvtxECmd and Chainsaw read Windows event logs. They do not find SQL injection; the new web analyser does.
- The tools' output formats were written from their documentation and checked with synthetic samples.
- Unusual HTTP methods (TRACE, CONNECT ...) are flagged after importing the example Sigma rules.
- Sigma rules that count events (timeframe, correlation) are not supported; the import says so.
