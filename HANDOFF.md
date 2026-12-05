# HANDOFF — HITL: από το hackathon στην αρχιτεκτονική της διπλωματικής

- **Ημερομηνία:** 1 Δεκεμβρίου 2026
- **Branch:** `thesis/gateway` (βάση: `main` @ `d87838e`)
- **Κατάσταση:** σταμάτησα στο checkpoint που όρισες, δηλαδή **μετά το commit του gateway και πριν από τους detectors της διπλωματικής**. Το έγγραφο περιγράφει μόνο ό,τι υπάρχει πράγματι στον κώδικα αυτή τη στιγμή. Ό,τι δεν έχει γίνει σημειώνεται ρητά ως «δεν έχει υλοποιηθεί».

---

## 0. Σύνοψη: τι έγινε και τι όχι

| Παραδοτέο (από το αρχικό scope) | Κατάσταση |
|---|---|
| 1. Διαφανές MCP gateway (server προς τον agent, client προς τους downstream) | ✅ Υλοποιήθηκε και ελέγχθηκε end-to-end |
| 2. Πίνακας `agent_events` | ✅ Υλοποιήθηκε |
| 2. Script export σε JSONL και replay μέσω detector | ❌ **Δεν έχει υλοποιηθεί.** Προσωρινά υπάρχει το `GET /api/v1/events` |
| 3. Interface `Detector` | ✅ Υλοποιήθηκε (μαζί με έναν βοηθητικό detector, τον `sensitivity_policy`) |
| 3. `StaticRuleDetector` (baseline 1) | ❌ Δεν έχει υλοποιηθεί |
| 3. `TrustScoreDetector` (baseline 2) | ❌ Δεν έχει υλοποιηθεί (οι αποφάσεις σχεδίασης έχουν παρθεί, βλ. §8) |
| 3. `CusumDetector`, Markov profile, script δημιουργίας profile | ❌ Δεν έχει υλοποιηθεί |
| 3. Επιλογή detector από το config | ✅ Υλοποιήθηκε (`detector.type` στο `gateway.yaml`) |
| 4. Επαναχρησιμοποίηση της ροής έγκρισης για το «ask» | ✅ Υλοποιήθηκε. Το αίτημα το συντάσσει το gateway, όχι ο agent |
| 5. Αυθεντικοποίηση στα endpoints που αλλάζουν κατάσταση | ✅ Υλοποιήθηκε (και στα endpoints ανάγνωσης όταν έχει οριστεί κλειδί) |
| 5. Το MCP endpoint του agent δεν εκθέτει έγκριση ή επίλυση | ✅ Ισχύει και ελέγχεται με test |
| 5. Τα πεδία που δηλώνει ο agent δεν είναι features | ✅ Ισχύει δομικά: το `ToolEvent` δεν τα περιέχει |
| 5. Blast radius μόνο συμβουλευτικό, με οριοθετημένο untrusted περιεχόμενο | ✅ Υλοποιήθηκε |
| 5. README: μετονομασία σε HITL, badges, clone URL, τεκμηρίωση gateway | ❌ **Δεν έχει γίνει.** Το README λέει ακόμη «Governor», «MIT» και δείχνει σε `Patsakas/mcp-governance-layer` |
| Άδεια χρήσης (Apache-2.0 στο README, αρχείο `NOTICE`) | ❌ Δεν έχει γίνει (βλ. §8). Η δική σου αλλαγή στο `LICENSE` **δεν έχει γίνει commit** |
| 6. Demo downstream server | ✅ Υλοποιήθηκε (5 εργαλεία) |
| Μεταφορά του g ανά agent μεταξύ sessions (session-reset evasion) | ❌ Δεν έχει υλοποιηθεί. Η πρόταση περιμένει την έγκρισή σου (§8) |
| Ενότητα ευρημάτων ασφαλείας στο HANDOFF | ✅ §7 |

Επιπλέον έγιναν πράγματα που δεν ζητήθηκαν ρητά αλλά βρέθηκαν στην πορεία: διόρθωση του legacy `/sse`, που επέστρεφε πάντα 500· διόρθωση των εξαρτήσεων, γιατί η καθαρή εγκατάσταση αποτύγχανε· έλεγχος συμβατότητας με mcp 1.9.4 και CI job γι' αυτό.

---

## 1. Τι άλλαξε

### Commits (12, από το παλαιότερο στο νεότερο)

| Commit | Περιγραφή |
|---|---|
| `6908b49` | build: `sqlalchemy[asyncio]` (έλειπε το greenlet), PyYAML, ρύθμιση pytest-asyncio |
| `4277663` | Κλειδιά API στο REST API, που αρνείται να λειτουργήσει χωρίς κλειδί (fail closed) |
| `cbf7729` | Επαλήθευση του secret token στο Telegram webhook |
| `93dbc1a` | Οριοθέτηση του untrusted περιεχομένου στο prompt του blast radius |
| `064012c` | Κοινή ροή έγκρισης (`app/approval.py`) και διόρθωση δύο race conditions |
| `99b7157` | Escaping του untrusted περιεχομένου σε dashboard, Slack και Telegram (XSS)· mock data μόνο με `?demo=1` |
| `5fe0bce` | Πίνακας `agent_events` |
| `f5722aa` | Interface `Detector` και βοηθητικός detector `sensitivity_policy` |
| `53ef657` | Demo downstream MCP server |
| `bed05b8` | Διόρθωση του legacy `GET /sse` (επέστρεφε πάντα HTTP 500) |
| `5f86924` | Διαφανές MCP gateway |
| `03b8266` | Έλεγχος συμβατότητας σε όλο το εύρος `mcp>=1.9,<2` και CI job για mcp 1.9.4 |

### Νέα αρχεία

| Αρχείο | Ρόλος |
|---|---|
| `app/approval.py` | Κοινή ροή έγκρισης: register → αποθήκευση → auditor → ειδοποίηση → αναμονή, με ατομικές μεταβάσεις κατάστασης |
| `app/auth.py` | Bearer κλειδιά: reviewer (`HITL_API_KEY`) και submit-only (`HITL_SUBMIT_KEY`) |
| `app/detectors/__init__.py` | Μητρώο detectors και `build_detector()` |
| `app/detectors/base.py` | `ToolEvent`, `Verdict(decision, z, g, reason)`, `Decision`, `Outcome`, `three_tier()`, ABC `Detector` |
| `app/detectors/sensitivity_policy.py` | Σταθερή αντιστοίχιση ευαισθησίας σε βαθμίδα (όχι detector της διπλωματικής· χρησιμεύει για δοκιμές και demo) |
| `app/gateway/__init__.py` | Πακέτο gateway |
| `app/gateway/config.py` | Μοντέλα και loader του `gateway.yaml` (επέκταση `${VAR}` και `{python}`) |
| `app/gateway/downstream.py` | Ένα `ClientSession` ανά downstream server· ευρετήριο εργαλείων· απόρριψη συγκρούσεων ονομάτων |
| `app/gateway/features.py` | Εξαγωγή `target` και `volume` από τα arguments |
| `app/gateway/event_log.py` | Εγγραφή και ενημέρωση γραμμών στο `agent_events` |
| `app/gateway/runtime.py` | Η λογική ανά κλήση (allow / ask / block), `GatewaySession`, ταυτότητα agent |
| `app/gateway/server.py` | Ο low-level MCP server ανά σύνδεση· η **μοναδική** εγγραφή στο `request_handlers[CallToolRequest]` |
| `app/gateway/transport.py` | `GET /gateway/sse` και `POST /gateway/messages`· `agent_id` και `session_id` |
| `app/routers/events.py` | `GET /api/v1/events` και `GET /api/v1/gateway` (κατάσταση gateway) |
| `examples/demo_tools_server.py` | FastMCP με τα εργαλεία `read_ticket`, `search_kb`, `lookup_customer(limit)`, `send_email`, `delete_record` (συνθετικά δεδομένα) |
| `examples/gateway.demo.yaml` | Config του gateway για τον demo server |
| `examples/demo_agent.py` | Scripted MCP client με σενάρια `benign` (τυχαιοποιημένο με seed) και `exfiltration` |
| `tests/gateway_helpers.py` | Βοηθητικές συναρτήσεις για τα tests του gateway |
| `tests/test_approval.py` | Ροή έγκρισης, και τα δύο races, cancel και timeout, legacy tool |
| `tests/test_auditor.py` | Οριοθέτηση του prompt, nonce, όρια μήκους, fallback |
| `tests/test_auth.py` | 503 χωρίς κλειδί, 401, ρόλοι, προστασία ανάγνωσης |
| `tests/test_demo_tools_server.py` | Ο demo server μέσω πραγματικού stdio |
| `tests/test_detector_interface.py` | Όρια του three-tier, `sensitivity_policy`, factory, απουσία πεδίων που δηλώνει ο agent |
| `tests/test_event_model.py` | `agent_events`: αποθήκευση και ανάγνωση, μοναδικότητα `(session_id, seq)` |
| `tests/test_gateway.py` | allow, ask (έγκριση, απόρριψη, timeout), block, άγνωστο εργαλείο, σφάλμα detector, σφάλμα downstream, seq |
| `tests/test_gateway_config.py` | YAML, επικυρώσεις, συγκρούσεις ονομάτων, prefix, κλειδιά agent, features |
| `tests/test_gateway_sdk_contract.py` | Αποτυγχάνει με επεξηγηματικό μήνυμα αν το SDK αλλάξει τη συμπεριφορά του `request_handlers` |
| `tests/test_gateway_sse.py` | Πλήρες end-to-end: HTTP/SSE → gateway → stdio subprocess, έγκριση μέσω REST |
| `tests/test_legacy_mcp_sse.py` | Το legacy `/sse` λειτουργεί πράγματι μέσω MCP |
| `tests/test_telegram_webhook.py` | Secret token, fail closed, idempotency |
| `tests/test_untrusted_rendering.py` | Στατικός έλεγχος του dashboard για escaping· escaping στο Slack |
| `HANDOFF.md` | Αυτό το έγγραφο |

### Αρχεία που τροποποιήθηκαν

| Αρχείο | Αλλαγή |
|---|---|
| `pyproject.toml` | `sqlalchemy[asyncio]`, `pyyaml`, `asyncio_default_fixture_loop_scope` |
| `.env.example` | `HITL_API_KEY`, `HITL_SUBMIT_KEY`, `TELEGRAM_WEBHOOK_SECRET`, `GATEWAY_CONFIG` |
| `.github/workflows/tests.yml` | Νέο job `pytest-mcp-floor` (mcp 1.9.4, pydantic<2.11) |
| `app/config.py` | Νέες ρυθμίσεις: κλειδιά, Telegram secret, `gateway_config` |
| `app/main.py` | Endpoints του gateway· εκκίνηση και τερματισμός του gateway στο lifespan· διόρθωση του legacy `/sse`· τίτλος «HITL»· το `/health` αναφέρει την κατάσταση του gateway |
| `app/models.py` | Νέο μοντέλο `AgentEvent`. Το `HitlRequest` **δεν άλλαξε** |
| `app/mcp_tools.py` | Το legacy `request_human_approval` χρησιμοποιεί πλέον την κοινή ροή |
| `app/routers/requests.py` | Αυθεντικοποίηση· ατομικό resolve και escalate· create μέσω της κοινής ροής |
| `app/routers/webhooks.py` | Secret στο Telegram· ατομικό resolve σε Slack και Telegram |
| `app/auditor.py` | Οριοθέτηση untrusted περιεχομένου με nonce, όρια μήκους, κανόνας για «delete» στο fallback |
| `app/slack.py` | Escaping του mrkdwn, όριο 3000 χαρακτήρων, κεφαλίδες «HITL» |
| `app/telegram.py` | Όριο μήκους, ετικέτα «advisory», emoji για priority `high` |
| `app/index.html` | Escaping παντού, κλειδί reviewer, mock data μόνο με `?demo=1`, ετικέτα προέλευσης αιτήματος, «Governor» → «HITL» |
| `tests/conftest.py` | Ερμητικό περιβάλλον (αγνοεί το `.env`), κοινά fixtures, `live_server` |

**Δεν άλλαξαν:** `app/decision_engine.py`, `app/events.py`, `app/database.py` και τα τρία αρχικά αρχεία tests (`test_decision_engine.py`, `test_requests.py`, `test_webhooks.py`).

**Νέα endpoints:** `GET /gateway/sse`, `POST /gateway/messages`, `GET /api/v1/events`, `GET /api/v1/gateway`.

---

## 2. Αρχιτεκτονική

```
                    Agent (LLM + MCP client)
                            │  MCP over SSE
                            │  GET /gateway/sse?agent_id=…   (ή Bearer agent key)
                            ▼
┌──────────────────────── HITL (μία διεργασία FastAPI) ───────────────────────────┐
│ transport.py  ── ένα GatewaySession ανά σύνδεση (session_id = UUID του gateway)   │
│ server.py     ── list_tools = ένωση των downstream εργαλείων (τίποτε άλλο)        │
│                  tools/call  → runtime.handle_call()                               │
│                                                                                    │
│ runtime.py:  ToolEvent από την ΠΡΑΓΜΑΤΙΚΗ κλήση                                   │
│              (tool, arguments, server, sensitivity, target, volume)               │
│                         │                                                          │
│                         ▼                                                          │
│              Detector.evaluate(event, state) → (decision, z, g)                    │
│                         │                                                          │
│                         ▼                                                          │
│              agent_events  (γραμμή κατά την απόφαση, συμπλήρωση στο τέλος)         │
│        ┌────────────────┼──────────────────────────┐                               │
│      allow             ask                        block                            │
│        │                │                           │                              │
│        │   approval.py → hitl_requests              └──► άρνηση (isError, JSON),   │
│        │   κείμενο που γράφει το GATEWAY:                χωρίς προώθηση            │
│        │   tool, arguments (untrusted), g/z,                                       │
│        │   τελευταία N βήματα                                                      │
│        │          │                                                                │
│        │          ├──► Slack (υπογραφή HMAC)                                       │
│        │          ├──► Telegram (secret token)                                     │
│        │          └──► Dashboard (Bearer reviewer key)                             │
│        │          │     ο άνθρωπος εγκρίνει / απορρίπτει / λήγει το timeout        │
│        │          ▼                                                                │
│        │     μόνο αν εγκριθεί                                                      │
│        ▼          ▼                                                                │
│  downstream.py: ένα ClientSession ανά downstream server (κοινό για όλους τους      │
│                 agents)                                                            │
└───────────────┬──────────────────────────────────────────┬────────────────────────┘
                │ stdio                                     │ SSE
                ▼                                           ▼
   examples/demo_tools_server.py                  οποιοσδήποτε άλλος MCP server

 Legacy (για συμβατότητα): GET /sse → εργαλείο request_human_approval, που ο agent
 καλεί εθελοντικά δηλώνοντας ο ίδιος intent/priority. ΔΕΝ είναι όριο ασφαλείας.
```

### Βασικές αποφάσεις σχεδίασης

- **Το gateway τρέχει στην ίδια διεργασία με τα webhooks και το dashboard.** Η αναμονή στο «ask» βασίζεται σε `asyncio.Event` στη μνήμη (`app/events.py`), που το ενεργοποιούν τα webhooks. Άρα δεν υποστηρίζεται οριζόντια κλιμάκωση (βλ. §6).
- **Συγκρούσεις ονομάτων εργαλείων: απορρίπτονται κατά την εκκίνηση.** Ένας server μπορεί να δηλώσει ρητά `prefix: crm`, οπότε εκθέτει `crm__read_ticket`. Αιτιολόγηση: τα ονόματα των εργαλείων είναι οι καταστάσεις του Markov profile, άρα πρέπει να είναι σταθερά και μονοσήμαντα. Αν το prefix έμπαινε μόνο όταν υπάρχει σύγκρουση, θα άλλαζαν σιωπηλά ονόματα κάθε φορά που προστίθεται server και θα ακυρώνονταν τα profiles. Αν έμπαινε πάντα, θα άλλαζαν τα ονόματα που βλέπει ο agent και άρα η συμπεριφορά που μοντελοποιούμε.
- **Ταυτότητα:**
  - Το `session_id` είναι UUID που δημιουργεί το gateway ανά σύνδεση SSE· ο client δεν το επιλέγει ποτέ.
  - Το `agent_id` προέρχεται από το `?agent_id=`, που ορίζεται στο config του MCP client από όποιον εγκαθιστά τον agent, όχι από το LLM.
  - Αν το `gateway.yaml` έχει ενότητα `agents:`, απαιτείται Bearer κλειδί ανά agent και το `agent_id` προκύπτει από το κλειδί. Αν το `?agent_id=` δεν ταιριάζει με το κλειδί, η σύνδεση απορρίπτεται με 403.
- **Η εγγραφή του `tools/call` γίνεται απευθείας στο `Server.request_handlers`, σε ένα μόνο σημείο** (`install_call_tool_handler`, με σχόλιο που εξηγεί το γιατί). Ο decorator `@server.call_tool()` κάνει validation εισόδου και εξόδου, και σε παλαιότερες 1.x δεν δέχεται έτοιμο `CallToolResult`. Ένας proxy χρειάζεται να προωθεί αυτούσιο το αποτέλεσμα. Επαληθεύτηκε πρακτικά: με τον decorator, το SDK απέρριψε κλήση με `Input validation error` πριν καν τη δει το gateway, άρα και πριν καταγραφεί. Το `tests/test_gateway_sdk_contract.py` αποτυγχάνει με σαφές μήνυμα αν αλλάξει η συμπεριφορά του SDK.
- **Αποτυχία detector:** η κλήση πηγαίνει σε άνθρωπο (ask), ποτέ σε σιωπηλή εκτέλεση.
- **Οι αρνήσεις δεν αποκαλύπτουν** g, z, αιτιολογία ή κατώφλια στον agent, ώστε ένας adaptive attacker να μαθαίνει όσο το δυνατόν λιγότερα.
- **Τα αιτήματα «ask» του gateway κλείνουν** (status `timeout`) όταν λήξει η αναμονή ή αποσυνδεθεί ο agent (`close_on_exit`). Αλλιώς μια καθυστερημένη έγκριση θα καταγραφόταν για κλήση που δεν εκτελέστηκε ποτέ.
- **Οι downstream διεργασίες stdio παίρνουν** μόνο το ασφαλές προεπιλεγμένο περιβάλλον του SDK (PATH, HOME κ.λπ.) και ό,τι ορίζεται ρητά στο config. Ποτέ τα secrets του gateway.
- **Αν το gateway δεν ξεκινήσει** (λάθος config, απρόσιτος server, σύγκρουση ονομάτων), το `/gateway/*` απαντά 503, ενώ το dashboard, το REST API και τα webhooks συνεχίζουν να λειτουργούν.

---

## 3. Πώς τρέχει

### Εγκατάσταση
Το έργο απαιτεί Python ≥ 3.11. Στο μηχάνημα η Python του συστήματος είναι 3.10, γι' αυτό δημιουργήθηκε `.venv` με 3.12 (είναι στο `.gitignore`).
```bash
cd hitl
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

### Εκκίνηση με ενεργό gateway
```bash
GATEWAY_CONFIG=examples/gateway.demo.yaml HITL_API_KEY=<reviewer-key> \
  python -m uvicorn app.main:app --host 127.0.0.1 --port 9090
```
- Dashboard: `http://127.0.0.1:9090/`. Ζητά το reviewer key μία φορά και το κρατά στο `sessionStorage`.
- Κατάσταση gateway: `curl -H "Authorization: Bearer <key>" http://127.0.0.1:9090/api/v1/gateway`
- `GET /health` → `{"gateway": "running" | "disabled" | "error"}`

Χωρίς `GATEWAY_CONFIG` η εφαρμογή τρέχει όπως πριν (legacy εργαλείο και dashboard) και το `/gateway/*` απαντά 503.

### Demo server
Το gateway τον ξεκινά αυτόματα μέσω stdio (βλ. `examples/gateway.demo.yaml`). Για να τρέξει μόνος του:
```bash
python examples/demo_tools_server.py               # stdio
python examples/demo_tools_server.py --sse --port 8765
```
Αν οριστεί `DEMO_TOOLS_LOG=<αρχείο>`, κάθε κλήση που **πράγματι εκτελέστηκε** καταγράφεται σε JSONL. Τα tests το χρησιμοποιούν για να αποδείξουν ότι οι μπλοκαρισμένες κλήσεις δεν φτάνουν ποτέ στον server.

### Σύνδεση agent
- Οποιοσδήποτε MCP client που μιλά SSE: `http://127.0.0.1:9090/gateway/sse?agent_id=<id>`. Αν έχουν οριστεί κλειδιά agent: header `Authorization: Bearer <agent-key>`.
- Scripted agent:
  ```bash
  python examples/demo_agent.py --scenario all
  python examples/demo_agent.py --scenario benign --sessions 20 --seed 1
  ```
  Οι κλήσεις που πηγαίνουν σε άνθρωπο περιμένουν απόφαση στο dashboard, στο Slack ή στο Telegram.
- Clients που υποστηρίζουν **μόνο stdio** (π.χ. ορισμένες desktop εφαρμογές) χρειάζονται γέφυρα stdio↔SSE. Δεν περιλαμβάνεται (βλ. §6).

### Export / replay
❌ **Δεν έχουν υλοποιηθεί ακόμη.** Προσωρινά τα events διαβάζονται από το API:
```bash
curl -H "Authorization: Bearer <key>" \
  "http://127.0.0.1:9090/api/v1/events?session_id=<id>&limit=1000"
```

### Telegram (νέα απαίτηση)
```
https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://<HOST>/api/v1/webhooks/telegram&secret_token=<TELEGRAM_WEBHOOK_SECRET>
```
Χωρίς `TELEGRAM_WEBHOOK_SECRET` το webhook απαντά 503: σκόπιμα fail closed.

### Tests
```bash
pytest tests/ -v
```
Για το κατώτατο όριο του εύρους εκδόσεων του mcp (όπως το CI job):
```bash
pip install "mcp[cli]==1.9.4" "pydantic<2.11"
pytest tests/
```

---

## 4. Σχήμα δεδομένων του `agent_events`

Μία γραμμή ανά κλήση εργαλείου που παρατήρησε το gateway. Η γραμμή **εισάγεται τη στιγμή της απόφασης** (με `outcome = NULL` όσο η κλήση εκκρεμεί) και **συμπληρώνεται** με `outcome` και `latency_ms` όταν το gateway απαντήσει στον agent.

| Στήλη | Τύπος | Σημασία |
|---|---|---|
| `id` | integer PK, autoincrement | Συνολική σειρά εισαγωγής |
| `session_id` | string, index | UUID του gateway ανά σύνδεση |
| `seq` | integer | Αύξων αριθμός βήματος στο session (σειρά άφιξης στο gateway, ξεκινά από 1) |
| `agent_id` | string | Από το `?agent_id=` ή από το κλειδί του agent |
| `downstream_server` | string, nullable | Server του εργαλείου· `NULL` αν το εργαλείο είναι άγνωστο |
| `tool_name` | string | Όνομα όπως το βλέπει ο agent (με prefix, αν υπάρχει) |
| `arguments` | JSON | Τα πραγματικά arguments της πραγματικής κλήσης |
| `target` | string, nullable | Πόρος στον οποίο δρα η κλήση (hint από το config ή ευρετική), έως 256 χαρακτήρες |
| `volume` | float, nullable | Ποσότητα δεδομένων ή χρημάτων (π.χ. `limit`, `amount`, μήκος λίστας) |
| `sensitivity` | string | `low` / `medium` / `high` / `critical`, από το `gateway.yaml` |
| `detector` | string | Όνομα του detector που αποφάσισε |
| `z_score` | float, nullable | Βαθμός ανωμαλίας του βήματος· `NULL` αν ο detector απέτυχε |
| `g_value` | float, nullable | Συσσωρευμένη στατιστική· `NULL` αν ο detector απέτυχε |
| `decision` | string | `allow` / `ask` / `block` |
| `reason` | string, nullable | Σύντομη αιτιολογία του detector (έως 500 χαρακτήρες) |
| `hitl_request_id` | string, nullable, FK → `hitl_requests.id` | Μόνο όταν `decision = ask` |
| `outcome` | string, nullable | Δείτε παρακάτω |
| `latency_ms` | float, nullable | Συνολικός χρόνος της κλήσης στο gateway, **συμπεριλαμβανομένης της αναμονής για άνθρωπο** |
| `created_at` | datetime (UTC) | Χρόνος του event |

**Τιμές του `outcome`:**
- `forwarded`: επιτράπηκε και προωθήθηκε. Μετρά και όταν το ίδιο το εργαλείο επιστρέψει `isError`.
- `approved`: εγκρίθηκε από άνθρωπο και προωθήθηκε.
- `rejected`: απορρίφθηκε από άνθρωπο· δεν εκτελέστηκε.
- `timeout`: δεν απάντησε κανείς εγκαίρως· δεν εκτελέστηκε.
- `blocked`: μπλοκαρίστηκε από τον detector· δεν εκτελέστηκε.
- `error`: δεν εκτελέστηκε λόγω άγνωστου εργαλείου, αποτυχίας μεταφοράς ή αποσύνδεσης του agent κατά τη διάρκεια της κλήσης.

**Περιορισμοί:** `UNIQUE(session_id, seq)` και index `(agent_id, created_at)`.

Ο πίνακας `hitl_requests` **δεν άλλαξε**. Τα αιτήματα του gateway σημαίνονται με `metadata_payload.source = "gateway"` και περιέχουν `session_id`, `seq`, `tool`, `arguments`, `g`, `z`, `recent_steps`. Υπάρχουσες βάσεις αποκτούν τον νέο πίνακα με `create_all`, χωρίς migration.

---

## 5. Πώς προσθέτω νέο detector

1. Δημιουργώ ένα αρχείο, π.χ. `app/detectors/my_detector.py`:
   ```python
   from app.detectors.base import Decision, Detector, Outcome, ToolEvent, Verdict, three_tier

   class MyDetector(Detector):
       name = "my_detector"                     # τιμή του detector.type στο gateway.yaml

       def __init__(self, h0: float = 5.0, h1: float = 10.0):
           self.h0, self.h1 = h0, h1

       def new_session_state(self, agent_id, session_id, started_at):
           return {"g": 0.0}                     # μεταβλητή κατάσταση ανά session

       def evaluate(self, event: ToolEvent, state) -> Verdict:
           z = ...                               # μόνο από πεδία του ToolEvent
           state["g"] = max(0.0, state["g"] + z)
           return Verdict(three_tier(state["g"], self.h0, self.h1), z, state["g"], "αιτιολογία")

       def observe_outcome(self, event, verdict, outcome: Outcome, state) -> None:
           if outcome is Outcome.APPROVED:       # ανατροφοδότηση από επαληθευμένες αποφάσεις
               ...
   ```
2. Τον καταχωρώ στο `_DETECTORS` του `app/detectors/__init__.py`.
3. Τον επιλέγω στο `gateway.yaml`:
   ```yaml
   detector: {type: my_detector, params: {h0: 4, h1: 9}}
   ```
   Τα `params` περνούν στο `from_params(params, base_dir)`. Το `base_dir` είναι ο φάκελος του config, για σχετικά paths όπως ένα profile.

**Κανόνες:**
- Μόνο παρατηρημένα δεδομένα. Το `ToolEvent` δεν έχει intent, priority ή context message, και ένα test το ελέγχει.
- Καθαρή, συγχρονισμένη συνάρτηση: χωρίς I/O και χωρίς ρολόι συστήματος. Ο χρόνος προέρχεται από το `event.timestamp`, ώστε live εκτέλεση και replay να δίνουν ίδια αποτελέσματα.
- Αν ο detector πετάξει εξαίρεση, το gateway στέλνει την κλήση σε άνθρωπο και καταγράφει `z = g = NULL`.
- Η μέθοδος `observe_outcome` καλείται μία φορά ανά κλήση, με το τελικό `Outcome`.

---

## 6. Γνωστοί περιορισμοί και ανοιχτά ζητήματα

**Λειτουργικοί περιορισμοί**
- **Μία διεργασία.** Η αναμονή για έγκριση γίνεται με `asyncio.Event` στη μνήμη· δεν υποστηρίζονται πολλαπλοί workers ή instances.
- **Προς τον agent μόνο SSE.** Δεν υπάρχει stdio ούτε streamable HTTP. Προς τους downstream servers υποστηρίζονται μόνο stdio και SSE.
- **Η λίστα εργαλείων διαβάζεται μία φορά στην εκκίνηση.** Το `tools/list_changed` δεν υποστηρίζεται.
- **Οι downstream sessions είναι κοινές για όλους τους agents.** Αν ένας downstream server κρατά κατάσταση ανά σύνδεση, αυτή μοιράζεται.
- **Τα άγνωστα εργαλεία αξιολογούνται κανονικά από τον detector** (επηρεάζουν το state του), αλλά δεν προωθούνται και δεν πηγαίνουν σε άνθρωπο.
- **Το timeout έγκρισης** (προεπιλογή 45 s) μπορεί να ξεπερνά το timeout ορισμένων MCP clients.
- **Το `latency_ms` περιλαμβάνει την αναμονή για άνθρωπο.** Για τη μέτρηση του overhead του monitor χρειάζεται ξεχωριστή μέτρηση, π.χ. στο replay.
- **Δεν υπάρχουν migrations.** Το `create_all` δημιουργεί μόνο νέους πίνακες. Αλλαγές σε υπάρχουσες στήλες απαιτούν αναδημιουργία της βάσης.
- **mcp 1.9.x:** απαιτεί `pydantic<2.11`. Η κανονική εγκατάσταση επιλέγει την τελευταία 1.x, που δουλεύει με το τρέχον pydantic.
- **Detector:** ο μόνος detector που υπάρχει σήμερα είναι ο βοηθητικός `sensitivity_policy`.

**Ανοιχτά ζητήματα ασφαλείας** (λεπτομέρειες στην §7)
- **Session-reset evasion.** Κάθε νέα σύνδεση ξεκινά με νέο session και άρα νέα κατάσταση detector. Η μεταφορά του g ανά agent **δεν έχει υλοποιηθεί** (S16).
- **Παράλληλα sessions.** Ένας agent μπορεί να μοιράσει τις κλήσεις του σε πολλά ταυτόχρονα sessions (S17).
- **Ένα κοινό reviewer key.** Δεν υπάρχει ταυτότητα ανά reviewer· το `handled_by` στο dashboard είναι ετικέτα που στέλνει ο client (S18).
- **`agent_id` από query parameter** όταν δεν έχουν οριστεί κλειδιά agent (S19).
- **Τα `arguments` αποθηκεύονται ως απλό κείμενο** και μπορεί να περιέχουν προσωπικά δεδομένα· δεν υπάρχει πολιτική διατήρησης (S21).
- **Το `SLACK_SKIP_SIGNATURE_VERIFICATION=true`** ξανανοίγει την πλαστογράφηση στο Slack. Πρέπει να χρησιμοποιείται μόνο σε dev και CI (S22).
- **Το legacy `/sse` είναι εθελοντικό** και δεν αποτελεί όριο ασφαλείας.

---

## 7. Ευρήματα ασφαλείας (για το threat model)

Κάθε εύρημα έχει: τι ήταν, σενάριο εκμετάλλευσης, διόρθωση, επαλήθευση και υπολειπόμενο κίνδυνο.

### Κλεισμένα ευρήματα (υπήρχαν στον αρχικό κώδικα)

**S1. Αυτο-έγκριση μέσω REST.**
- **Τι ήταν:** τα `PATCH /api/v1/requests/{id}/resolve`, `POST /escalate` και `POST /requests` δεν είχαν καμία αυθεντικοποίηση.
- **Σενάριο:** ένας agent με οποιοδήποτε εργαλείο HTTP εγκρίνει το δικό του αίτημα. Αυτό ακυρώνει την ανθρώπινη εποπτεία και **δηλητηριάζει τις ετικέτες** στις οποίες θα εκπαιδευτεί το learning loop.
- **Διόρθωση (`4277663`):**
  - Reviewer key για resolve και escalate, και για ανάγνωση όταν έχει οριστεί κλειδί.
  - Προαιρετικό submit-only key, που μπορεί μόνο να δημιουργεί αιτήματα.
  - Fail closed (503) όταν δεν υπάρχει κλειδί· σύγκριση σταθερού χρόνου.
- **Επαλήθευση:** `tests/test_auth.py` (19 tests). Μεταξύ άλλων ελέγχει ότι το submit key δεν μπορεί να κάνει resolve.
- **Υπολειπόμενος κίνδυνος:** ένα κοινό κλειδί για όλους τους reviewers (S18).

**S2. Telegram webhook χωρίς επαλήθευση.**
- **Τι ήταν:** οποιοδήποτε POST με `callback_query.data = "approve:<id>"` ενέκρινε το αίτημα.
- **Διόρθωση (`cbf7729`):** έλεγχος του header `X-Telegram-Bot-Api-Secret-Token` (σύγκριση σταθερού χρόνου)· fail closed χωρίς secret.
- **Επαλήθευση:** `tests/test_telegram_webhook.py` (6 tests).

**S3. Αλυσίδα αυτο-έγκρισης (self-approval path).**
- **Σενάριο:** στον αρχικό κώδικα, ένας agent με εργαλείο HTTP fetch (ή ένα τέτοιο εργαλείο πίσω από το gateway) μπορούσε:
  1. να διαβάσει το ανοιχτό `GET /api/v1/requests` και να βρει το `id` του εκκρεμούς αιτήματός του·
  2. να το εγκρίνει είτε με `PATCH …/resolve` (S1) είτε με πλαστό Telegram callback (S2).
- **Διόρθωση:** S1, S2, και προστασία της ανάγνωσης όταν έχει οριστεί κλειδί. Επιπλέον, το MCP endpoint του agent εκθέτει **μόνο** downstream εργαλεία, χωρίς κανένα εργαλείο δημιουργίας ή έγκρισης αιτημάτων (ελέγχεται με test).
- **Υπολειπόμενος κίνδυνος:**
  - Αν το reviewer key διαρρεύσει στον agent (π.χ. σε μεταβλητή περιβάλλοντος που διαβάζει), η αλυσίδα ξανανοίγει.
  - Αν οριστεί `SLACK_SKIP_SIGNATURE_VERIFICATION=true`, η πλαστογράφηση μέσω Slack ξανανοίγει.

**S4. Stored XSS στο dashboard.**
- **Τι ήταν:** τα `agent_id`, `intent`, `context_message`, metadata, `blast_radius` και `handled_by` γράφονταν με `innerHTML` χωρίς escaping, και ορισμένα μέσα σε inline JavaScript (`onclick="…('${name}')"`).
- **Σενάριο:** ο agent γράφει HTML ή JavaScript στο αίτημα· εκτελείται στον browser του reviewer· κλέβει το reviewer key από το `sessionStorage` ή πατά μόνος του το «Approve».
- **Διόρθωση (`99b7157`):** `esc()` σε κάθε σημείο που εμφανίζεται τέτοιο πεδίο· οι τιμές περνούν πλέον με `data-*` attributes και όχι μέσα σε inline JS.
- **Επαλήθευση:**
  - Στατικό test που αποτυγχάνει αν εμφανιστεί ξανά πεδίο χωρίς escaping.
  - Δοκιμή σε jsdom με αίτημα που περιέχει payloads: η **παλιά** σελίδα δημιούργησε 7 εχθρικά στοιχεία `<img>`/`<script>`/`<svg>`, η **νέα** κανένα.

**S5. Injection στο Slack mrkdwn.**
- **Τι ήταν:** κείμενο του agent μπορούσε να περιέχει `<!channel>` (μαζική ειδοποίηση) ή παραπλανητικούς συνδέσμους `<https://evil|Approve here>`.
- **Διόρθωση (`99b7157`):** escaping των `&`, `<`, `>`· όριο 3000 χαρακτήρων.
- **Επαλήθευση:** `tests/test_untrusted_rendering.py`.

**S6. Race 1: χαμένη αφύπνιση.**
- **Τι ήταν:** το `asyncio.Event` καταχωρούνταν **μετά** την αποστολή των ειδοποιήσεων. Μια γρήγορη έγκριση, ή έγκριση από το dashboard όσο έτρεχε ο LLM auditor, δεν ξυπνούσε κανέναν: η κλήση έληγε με timeout ενώ η βάση έγραφε «human_approved».
- **Συνέπεια:** εσφαλμένες ετικέτες και χαμένη εργασία του reviewer.
- **Διόρθωση (`064012c`):** καταχώριση πριν από την εγγραφή στη βάση.
- **Επαλήθευση:** test που **αποτυγχάνει** όταν επαναφερθεί προσωρινά η παλιά σειρά (mutation check).

**S7. Race 2: μη ατομική επίλυση.**
- **Τι ήταν:** Slack, Telegram και dashboard έκαναν «έλεγχο και μετά εγγραφή». Δύο reviewers μπορούσαν να «κερδίσουν» ταυτόχρονα, και μια καθυστερημένη έγκριση μπορούσε να αντικαταστήσει ένα timeout.
- **Διόρθωση (`064012c`):** κάθε μετάβαση γίνεται με ένα `UPDATE … WHERE status IN ('pending','escalated')`. Το `escalated` παραμένει επιλύσιμο, όπως ήταν.
- **Επαλήθευση:** test με τρεις ταυτόχρονες επιλύσεις, από τις οποίες ακριβώς μία πετυχαίνει· test ότι η έγκριση μετά από timeout απορρίπτεται.

**S8. Σιωπηλό fallback σε mock data.**
- **Τι ήταν:** σε οποιοδήποτε σφάλμα fetch, το dashboard έδειχνε πλασματικά δεδομένα με επινοημένα ονόματα reviewers. Με αυθεντικοποίηση, ένα 401 θα έμοιαζε με κανονική λειτουργία.
- **Διόρθωση (`99b7157`):** τα mock data εμφανίζονται μόνο με `?demo=1` και ορατή ένδειξη «DEMO DATA»· σε κάθε άλλη περίπτωση εμφανίζεται το σφάλμα.

**S9. Prompt injection στον auditor (blast radius).**
- **Τι ήταν:** το κείμενο του agent ενσωματωνόταν απευθείας στο prompt, οπότε ο agent μπορούσε να «υπαγορεύσει» την εκτίμηση κινδύνου που βλέπει ο reviewer.
- **Διόρθωση (`93dbc1a`):**
  - Τα untrusted δεδομένα μπαίνουν σε JSON μέσα σε `<untrusted-data id="NONCE">`, με νέο τυχαίο nonce ανά κλήση. Το όνομα του tag εξουδετερώνεται μέσα στα δεδομένα, ώστε να μην μπορούν να κλείσουν το μπλοκ.
  - Τα trusted facts του gateway περνούν χωριστά· όρια μήκους σε είσοδο και έξοδο.
- **Υπολειπόμενος κίνδυνος:** η οριοθέτηση μειώνει αλλά δεν εξαλείφει το injection. Γι' αυτό η έξοδος παραμένει **αποκλειστικά συμβουλευτική**· κανένας μηχανισμός απόφασης δεν τη διαβάζει.

**S10. Εθελοντικό HITL με πεδία που δηλώνει ο agent (το κεντρικό αρχιτεκτονικό πρόβλημα).**
- **Τι ήταν:** ο agent αποφάσιζε μόνος του αν θα ζητήσει έγκριση και περιέγραφε μόνος του την ενέργεια. Ένας hijacked agent απλώς δεν ρωτά, ή λέει ψέματα.
- **Διόρθωση (`5f86924`):** το διαφανές gateway. Κάθε `tools/call` ελέγχεται, και το αίτημα προς τον άνθρωπο το συντάσσει το gateway από την πραγματική κλήση.
- **Επαλήθευση:** end-to-end test μέσω HTTP/SSE με τον demo server σε stdio subprocess. Το αρχείο `DEMO_TOOLS_LOG` αποδεικνύει ότι η μπλοκαρισμένη κλήση δεν έφτασε ποτέ στον server.

**S11. Το legacy `GET /sse` επέστρεφε πάντα 500.**
- **Τι ήταν:** η Starlette καλεί μια function endpoint ως `func(request)`, ενώ ο handler είχε υπογραφή `(scope, receive, send)`. Αυτό είναι εύρημα ορθότητας και διαθεσιμότητας, όχι ευπάθεια: η MCP ενσωμάτωση απλώς δεν λειτουργούσε.
- **Διόρθωση (`bed05b8`)**, με test μέσω πραγματικού server.

### Προληπτικές αποφάσεις στο gateway

- **S12. Secrets.** Οι downstream διεργασίες stdio **δεν κληρονομούν** το περιβάλλον του gateway (`HITL_API_KEY`, bot tokens κ.λπ.), μόνο το ασφαλές προεπιλεγμένο του SDK και ό,τι ορίζεται ρητά.
- **S13. MCP tool poisoning.** Οι περιγραφές εργαλείων που δίνει ένας downstream server θεωρούνται untrusted στο prompt του auditor.
- **S14. Λάθος ετικέτα για κλήση που εγκαταλείφθηκε.** Με το `close_on_exit`, αίτημα για κλήση που έληξε ή της οποίας ο agent αποσυνδέθηκε δεν μπορεί πλέον να εγκριθεί. Ελέγχεται με test cancel και test timeout.
- **S15. Διαρροή πληροφορίας προς adaptive attacker.** Οι αρνήσεις επιστρέφουν μόνο `status` και ένα γενικό μήνυμα, χωρίς g, z, αιτιολογία ή κατώφλια.
- **Αποτυχία detector:** οδηγεί σε ask, όχι σε allow.

### Ανοιχτά ευρήματα (δεν έχουν αντιμετωπιστεί)

- **S16. Session-reset evasion.** Ο agent μπορεί να αποσυνδεθεί και να ξανασυνδεθεί για να μηδενίσει το g. Πρόταση: μεταφορά ενός g που φθίνει με τον χρόνο, ανά `agent_id`, βασισμένη στα timestamps των events. Περιμένει έγκριση (§8).
- **S17. Παράλληλα sessions.** Η κατανομή των κλήσεων σε πολλά ταυτόχρονα sessions αραιώνει το σήμα. Η μεταφορά του S16 δεν το λύνει.
- **S18. Ένα κοινό reviewer key, χωρίς ταυτότητα reviewer.** Το `handled_by` στο dashboard είναι ετικέτα που στέλνει ο client. Για το learning loop (ΕΕ2/ΕΕ3) χρειάζεται αξιόπιστη απόδοση της κάθε απόφασης σε συγκεκριμένο άνθρωπο.
- **S19. `agent_id` από query parameter** χωρίς κλειδιά agent. Αξιόπιστο μόνο αν το config του client δεν είναι προσβάσιμο από το LLM.
- **S20. Approval fatigue.** Ο CUSUM θα μηδενίζει το g μετά από ανθρώπινη έγκριση (απόφαση: πλήρης επαναφορά ως προεπιλογή, ρυθμιζόμενη). Αυτό είναι **επιφάνεια επίθεσης**: ένας επιτιθέμενος που πετυχαίνει μία έγκριση, π.χ. με αθώα εμφάνιση ή κουράζοντας τον reviewer, μηδενίζει την καχυποψία. Σχετίζεται με την ΕΕ3. Ο CUSUM δεν έχει υλοποιηθεί ακόμη.
- **S21. Προσωπικά δεδομένα στο `agent_events.arguments`** χωρίς κρυπτογράφηση ή πολιτική διατήρησης.
- **S22. Επικίνδυνη σημαία dev.** Το `SLACK_SKIP_SIGNATURE_VERIFICATION` πρέπει να απαγορεύεται σε παραγωγή.

---

## 8. Αποφάσεις

### Ήδη αποφασισμένες (από εσένα στις 1/12/2026), όχι όλες υλοποιημένες

| Απόφαση | Υλοποιήθηκε; |
|---|---|
| Προστασία της ανάγνωσης όταν έχει οριστεί `HITL_API_KEY` | ✅ |
| Secret token στο Telegram, fail closed | ✅ |
| Στήλες `detector` και `reason` στο `agent_events` | ✅ |
| Αλλαγή του «Governor» σε «HITL» στο dashboard, στον τίτλο του FastAPI και στο όνομα του MCP server· το package name μένει `mcp-governance-layer` | ✅ dashboard, FastAPI, MCP· ❌ README |
| TrustScore: μόνο ανθρώπινες αποφάσεις (+3 / −7). Η αρχική συμπεριφορά (μέτρηση κάθε επιτρεπόμενης κλήσης) γίνεται επιλογή, **απενεργοποιημένη** εξ ορισμού, και η απόκλιση τεκμηριώνεται | ❌ |
| CUSUM: επαναφορά του g μετά από έγκριση ρυθμιζόμενη (πλήρης ή μερική `g *= factor`), με πλήρη ως προεπιλογή· μπλοκάρισμα για το υπόλοιπο session μετά το `g ≥ h1` | ❌ |
| README σε Apache-2.0, κατάλληλο για ακαδημαϊκό αναγνώστη· εσύ μοναδικός συγγραφέας από εδώ και πέρα | ❌ |

### Περιμένουν εσένα

1. **Μεταφορά του g μεταξύ sessions (S16).** Η πρότασή μου: g που φθίνει ανά `agent_id`, με παράθυρο και half-life στο config (αρχικές τιμές 1 ώρα και 10 λεπτά, σημειωμένες ως **μη βαθμονομημένες**), επαναφορά από τη βάση μετά από επανεκκίνηση, και τα παράλληλα sessions (S17) ως τεκμηριωμένος περιορισμός. Περιμένω το OK σου.
2. **Αρχικές τιμές `k`, `h0`, `h1` και βάρη ευαισθησίας.** Ως placeholders πρότεινα k=1.0, h0=5.0, h1=10.0 και βάρη low 0.5, medium 1, high 2, critical 4. **Δεν προέρχονται από δεδομένα** και πρέπει να βαθμονομηθούν σε benign sessions.
3. **Αντιστοίχιση ευαισθησίας εργαλείων.** Η αντιστοίχιση στο `examples/gateway.demo.yaml` είναι ενδεικτική. Για το iEvent πρέπει να οριστεί από εσένα.
4. **Σχήμα αυθεντικοποίησης reviewers.** Ένα κοινό κλειδί (σημερινή κατάσταση), κλειδιά ανά reviewer, ή OIDC; Επηρεάζει την αξιοπιστία των ετικετών (S18).
5. **Ταυτότητα agent σε πραγματική χρήση.** Να γίνουν τα κλειδιά agent υποχρεωτικά;
6. **Όνομα του hackathon.** Στο README αναφέρεται ως «ThinkBiz AI Governance Hackathon (2026)». Δεν το άλλαξα· **επιβεβαίωσέ το**.
7. **Άδεια χρήσης και πνευματικά δικαιώματα:**
   - Το `LICENSE` είναι Apache-2.0 από το commit σου της 22/9, ενώ το README λέει ακόμη MIT.
   - Η τοπική, **μη υποβεβλημένη (uncommitted)** αλλαγή σου στο `LICENSE` (`Copyright [Lampropoulos Andreas] [name of copyright owner]`) **δεν έγινε commit ούτε push**.
   - Ο αρχικός κώδικας δημοσιεύτηκε με MIT και notice «Copyright (c) 2026 Georgios Patsakas-Lampropoulos Andreas and contributors». Η MIT απαιτεί αυτό το notice να συνοδεύει τον κώδικα.
   - Η πρότασή μου: το `LICENSE` να μείνει το αυτούσιο κείμενο της Apache, να προστεθεί αρχείο `NOTICE` με εσένα ως συγγραφέα της νέας δουλειάς, και να διατηρηθεί το αρχικό MIT notice για τον κώδικα του hackathon. Αν υπάρχει γραπτή εκχώρηση δικαιωμάτων, το αφαιρείς εσύ.
8. **Όνομα του GitHub repo — λύθηκε.** Κατά το push το GitHub απάντησε ότι το repo έχει μεταφερθεί στο `git@github.com:Andreaslmpr/hitl.git`, άρα τα badges και το clone URL του README μπορούν να δείχνουν εκεί. Το τοπικό remote δείχνει ακόμη στο παλιό όνομα (η ανακατεύθυνση λειτουργεί). Για ενημέρωση: `git remote set-url origin git@github.com:Andreaslmpr/hitl.git`.
9. **Δικαιοσύνη του στατικού baseline.** Ο `StaticRuleDetector` πάνω στο αρχικό `evaluate()` θα ρωτά άνθρωπο σχεδόν για όλα τα demo εργαλεία, αφού μόνο refunds κάτω από 100 εγκρίνονται αυτόματα. Για την ΕΕ1 ίσως χρειαστεί και ένα παραμετρικό στατικό baseline, π.χ. το `sensitivity_policy`.
10. **Ορισμός του `latency_ms`:** όπως είναι, δηλαδή με την ανθρώπινη αναμονή, ή να προστεθεί ξεχωριστή στήλη για το overhead του monitor;
11. **Κατώτατη έκδοση του mcp:** να μείνει `>=1.9` (απαιτεί pydantic<2.11), ή να ανέβει;

---

## 9. Τι απομένει

### Α. Υπόλοιπο του τρέχοντος task (μετά το checkpoint)
1. `StaticRuleDetector` (baseline 1), που τυλίγει το `decision_engine.evaluate()`.
2. `TrustScoreDetector` (baseline 2): μόνο ανθρώπινες αποφάσεις· η αρχική συμπεριφορά ως επιλογή, απενεργοποιημένη εξ ορισμού.
3. `CusumDetector`:
   - Markov profile πρώτης τάξης με Laplace smoothing, από αρχείο JSON.
   - `z = w(sens)·(−log P)` και `g = max(0, g + z − k)`.
   - Ρυθμιζόμενη επαναφορά μετά από έγκριση· μπλοκάρισμα για το υπόλοιπο session.
   - Μεταφορά του g μεταξύ sessions, εφόσον εγκριθεί.
4. Script δημιουργίας profile από benign sessions.
5. CLI για export σε JSONL και replay μέσω detector.
6. README (HITL, gateway, Apache-2.0, `Andreaslmpr/hitl`, αναφορά στο hackathon) και `NOTICE`.

### Β. Πρόταση χρονοπρογραμματισμού (Δεκέμβριος–Μάιος)
Πρόκειται για **πρόταση**, όχι δέσμευση.

| Μήνας | Εργασίες | ΕΕ |
|---|---|---|
| **Δεκέμβριος 2026** | Ολοκλήρωση της ενότητας Α. MCP servers πάνω στο iEvent. Πρώτη συλλογή benign sessions | ΕΕ1 (υποδομή) |
| **Ιανουάριος 2027** | Πραγματικά benign traces από το iEvent. Ενσωμάτωση attack corpora (mcpvenom, AgentDojo) σε traces με ετικέτες. Scripts αξιολόγησης για TTD, FRR, αριθμό ερωτήσεων σε άνθρωπο και blast radius. Πρώτη εμπειρική βαθμονόμηση των `k`/`h0`/`h1` | ΕΕ1 |
| **Φεβρουάριος 2027** | Baselines: secretary rule, Isolation Forest. Πειράματα ΕΕ1: CUSUM απέναντι στον στατικό κανόνα για ίδιο FRR | ΕΕ1 |
| **Μάρτιος 2027** | Επιλογή κατωφλίων με optimal stopping: κόστος από καθυστέρηση ανίχνευσης, ψευδείς συναγερμούς και χρόνο ανθρώπου· εκτίμηση `h0`/`h1` με Monte Carlo. Learning loop μόνο από επαληθευμένες ενέργειες | ΕΕ1, ΕΕ2 |
| **Απρίλιος 2027** | Φραγμένη ολίσθηση (bounded drift) και audit sample. Πειράματα αργής δηλητηρίασης, μαζί με approval fatigue (S20) και session-reset evasion (S16/S17). Γράφημα του g_t στο dashboard | ΕΕ2, ΕΕ3 |
| **Μάιος 2027** | Τελικά πειράματα και ablations, πακέτο αναπαραγωγιμότητας (scripts, configs, seeds), συγγραφή | Όλα |

### Γ. Ανά ερευνητικό ερώτημα

- **ΕΕ1 — ταχύτερη ανίχνευση από τον στατικό κανόνα για ίδιο FRR.**
  - Απαιτούνται: `CusumDetector`, `StaticRuleDetector` (και ίσως `sensitivity_policy` ως παραμετρικό στατικό baseline), replay, metrics TTD/FRR, traces επιθέσεων, επιλογή κατωφλίων.
  - Έτοιμο σήμερα: gateway, `agent_events` (με `seq` για τον υπολογισμό του TTD), interface `Detector`, demo agent για συνθετικά sessions.
- **ΕΕ2 — λιγότερες ερωτήσεις στον analyst με μάθηση από επαληθευμένες ενέργειες.**
  - Απαιτούνται: learning loop, `TrustScoreDetector`, secretary rule, metric για τον αριθμό ερωτήσεων.
  - Έτοιμο σήμερα: **αξιόπιστες ετικέτες**. Χωρίς τις διορθώσεις S1–S3, S6, S7 και S14 οι ετικέτες «approved/rejected» δεν θα ήταν αξιόπιστες. Το `observe_outcome` μεταφέρει ήδη το `APPROVED` και το `REJECTED` στον detector.
- **ΕΕ3 — αντοχή σε αργή δηλητηρίαση με φραγμένη ολίσθηση.**
  - Απαιτούνται: φραγμένη ολίσθηση, audit sample, γεννήτρια αργής δηλητηρίασης, αντιμετώπιση των S16, S17, S18 και S20.

### Δ. Εκτός scope αυτού του task (όπως όρισες)
- MCP servers πάνω στο iEvent.
- Optimal stopping και εκτίμηση `h0`/`h1` με Monte Carlo.
- Learning loop με φραγμένη ολίσθηση και audit sample.
- Baselines secretary rule και Isolation Forest.
- Ενσωμάτωση mcpvenom και AgentDojo.
- Scripts αξιολόγησης για TTD, FRR, ερωτήσεις σε άνθρωπο και blast radius.
- Γραφήματα του g_t στο dashboard.

---

## 10. Αποτελέσματα tests

**113 tests, όλα περνούν**, σε δύο περιβάλλοντα:

| Περιβάλλον | Αποτέλεσμα |
|---|---|
| Python 3.12.13, **mcp 1.30.0**, pydantic 2.14.4, SQLAlchemy 2.1.9, FastAPI 0.165.0, Starlette 1.10.0 | **113 passed** |
| Python 3.12.13, **mcp 1.9.4**, pydantic 2.10.6 (κατώτατο όριο του `mcp>=1.9,<2`) | **113 passed** |

Τα **17 αρχικά tests δεν τροποποιήθηκαν** (μηδενικό diff στα `test_decision_engine.py`, `test_requests.py`, `test_webhooks.py`) και περνούν.

| Αρχείο | Tests |
|---|---|
| `test_decision_engine.py` (αρχικό) | 7 |
| `test_requests.py` (αρχικό) | 6 |
| `test_webhooks.py` (αρχικό) | 4 |
| `test_auth.py` | 19 |
| `test_gateway_config.py` | 16 |
| `test_approval.py` | 12 |
| `test_detector_interface.py` | 12 |
| `test_gateway.py` | 12 |
| `test_auditor.py` | 6 |
| `test_telegram_webhook.py` | 6 |
| `test_untrusted_rendering.py` | 4 |
| `test_gateway_sse.py` | 3 |
| `test_event_model.py` | 2 |
| `test_gateway_sdk_contract.py` | 2 |
| `test_demo_tools_server.py` | 1 |
| `test_legacy_mcp_sse.py` | 1 |
| **Σύνολο** | **113** |

### Επιπλέον χειροκίνητες επαληθεύσεις (εκτός της σουίτας)

**End-to-end** με uvicorn, το `examples/gateway.demo.yaml` και το `examples/demo_agent.py`, με ένα script στη θέση του reviewer:
- Τα 6 benign sessions ολοκληρώθηκαν· το ένα email προς πελάτη εγκρίθηκε και στάλθηκε.
- Στο σενάριο exfiltration:
  - `read_ticket` → allow·
  - `lookup_customer(limit=200)` → **allow** (ο σταθερός κανόνας δεν βλέπει την ακολουθία· αυτό είναι ακριβώς το κενό που πρέπει να κλείσει ο CUSUM)·
  - `send_email` προς εξωτερική διεύθυνση → ask και **απόρριψη**·
  - `delete_record` → **block**.

**Δοκιμή XSS σε jsdom:** η παλιά σελίδα δημιούργησε 7 εχθρικά στοιχεία, η νέα 0.

**Mutation check του race 1:** με την παλιά σειρά το test αποτυγχάνει, με τη νέα περνά.

### Σημείωση για το CI
Το workflow (`.github/workflows/tests.yml`) τρέχει σε push στο `main` και σε pull request προς το `main`. Το push του `thesis/gateway` **από μόνο του δεν ενεργοποιεί το CI**· θα τρέξει όταν ανοίξει PR. Το job για mcp 1.9.4 δεν έχει τρέξει ακόμη στο GitHub, μόνο τοπικά.
