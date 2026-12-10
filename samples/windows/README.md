# Windows event samples

Synthetic events (invented host, users and the documentation address 203.0.113.77) in the output formats of the tools
analysts use; no real logs. The story: password guessing against DC01, a successful remote desktop logon, an encoded
PowerShell command, a new administrator account, a suspicious service, and the security log cleared.

| File | Format |
|---|---|
| `evtxecmd.csv`, `evtxecmd.json` | Eric Zimmerman's EvtxECmd (`--csv`, `--json`): events, the app's own rules run on them |
| `chainsaw-hunt.jsonl`, `chainsaw-hunt.json` | Chainsaw `hunt --jsonl` / `--json`: each detection becomes an alert |
| `hayabusa.csv` | Hayabusa `csv-timeline`: each detection becomes an alert |

`.evtx` files can be uploaded directly when the app runs on Windows.
