# Chrome extension and demo

Optional extension from the extended proposal. It only asks the local backend for a verdict, it never loads
or renders untrusted content itself. Page fetching happens in the Docker sandbox on the backend.

## Run the demo

```bash
python backend/api.py          # terminal 1, http://127.0.0.1:5000
python demo/serve.py           # terminal 2, harmless clone page served on localhost:8000
python demo/run_cases.py       # optional: scores demo/cases.txt from the command line
```
Chrome: `chrome://extensions`, Developer mode, Load unpacked, pick `extension/`.

- The popup shows the fast verdict, confidence and top SHAP reasons as soon as it opens, and has a Deep scan button.
- Phishing samples in `demo/cases.txt` are only scored as text. Do not open them in a browser.
- To see the warning page without touching a real phishing site, open
  `http://paypal-secure-login.verify-account.localhost:8000/login.html`. Chrome resolves `*.localhost` to your own
  machine, so it is the harmless clone page, but the scary-looking hostname scores about 0.80 and gets flagged.

## Fast check vs deep scan (trade-off)

| | Fast (`/scan/fast`) | Deep (`/scan/deep`) |
|---|---|---|
| Input | URL string only | URL plus the page, loaded in the sandbox |
| Time | about 0.15 s | about 6.7 s in one test |
| Opens the page | never | yes, inside the firewalled container |
| Training data | all 751 rows | only the 290 rows whose page loaded |
| Grouped CV F1 | 0.815 (+/- 0.044) | 0.796 (+/- 0.136, small sample) |
| Failure | none | falls back to fast if Docker or the page is unavailable |

The deep model is not better (0.796 vs 0.815), it trained on 290 rows and only 290 of 751 pages load, so I would
not claim it helps. Its content features rarely fire (see `docs/security-analysis.md`). The fast path is
the one that suits real-time use, which is why the extension checks every navigation with it and keeps deep
scan as a manual button.

## Limits

`onBeforeNavigate` cannot block a navigation, it can only redirect shortly after the page starts loading.
Tested in Chromium 149 (warning page, Proceed anyway, backend page skipped). Not tested in Google Chrome itself. See `docs/extension-workflow.md`.
