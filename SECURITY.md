# Security

CloudDoctor reads IAM policy JSON and reports risks. It is a local tool: it keeps scan history in a SQLite file and has no login, so it must not be exposed to the internet.

## Report a problem
Open a private security advisory on GitHub ("Security" tab, "Report a vulnerability"), or email shashank.edu02@gmail.com. Please do not file public issues for vulnerabilities. Expect a reply within a week.

## What is protected
- **Host check** (`backend/app/guard.py`): only `localhost`, `127.0.0.1` and `[::1]` are served. This stops DNS-rebinding pages from reading scans. Change with `CLOUDDOCTOR_ALLOWED_HOSTS`.
- **Request size**: writes need a `Content-Length` of at most 300 KB; chunked uploads get 411; policies over 256 KB get 413.
- **Regex safety**: IAM wildcards are compiled with `fnmatch`, which cannot backtrack for minutes (a 1.6 KB `*?*?` policy used to take 17 s).
- **History cap**: only the newest 500 scans are kept (`CLOUDDOCTOR_MAX_SCANS`).
- **CORS**: only `localhost:5173` and `127.0.0.1:5173`.
- **SQL**: every query is parameterised. **No secrets** are read or stored; uploaded policies are never executed.
- **Dependencies**: runtime pins are in `backend/requirements.txt`, test tools in `requirements-dev.txt`. Dependabot and `pip-audit` run in CI.
- **Browser page**: the built UI ships a strict Content-Security-Policy.

## Not covered
No authentication, no TLS, no multi-user separation. Run it on your own machine only.
