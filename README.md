# allauth-papermerge-reachability-demo

A small Django-style app that **calls vulnerable library functions** so the SAST/SCA pipeline
can prove *Python reachability*. It exercises three vulnerable methods across two dependencies,
plus negative controls that must **not** be attributed.

| Dependency (pinned) | Vulnerable method | Called in |
|---|---|---|
| `django-allauth==65.19.3` | `filter_users_by_username()` | `app/accounts.py` |
| `django-allauth==65.19.3` | `filter_users_by_email()` | `app/accounts.py` |
| `papermerge-core==3.5.3` | `docver_path()` | `app/documents.py` |

CVEs are irrelevant to the demo — this is purely a reachability fixture. `node_modules`-style
installed packages are intentionally not committed; the Python extractor has no site-packages
and resolves the call from the file's own `import` statement alone (every third-party call is
marked EXTERNAL by construction, `resolutionStatus = 0`).

## How Python reachability works here

The engine rule is `sca-reachability-python.dl`. It differs from Java/JS-TS: a Python call's
resolved signature is a **dotted name with no parameter list**, and the **package root** (not a
classpath/resolution status) is the trust signal. The root comes from a dependency-resolution
snapshot that maps each distribution to its import top-level package:

- `django-allauth` → import root `allauth`
- `papermerge-core` → import root `papermerge`

The generated target is `vuln_target(cveId, artifact, root, suffix, head)` — e.g.
`(…, django-allauth, allauth, .filter_users_by_username, filter_users_by_username)`.

**Qualified clause (the one this demo exercises).** A call is reachable when its resolved
signature both:

- **starts with** `root + "."` (keeps the app's own same-named functions out), **and**
- **ends with** the CVE method name (precision).

The extractor builds that signature from the `from … import …` statement via libcst's
QualifiedNameProvider, so `from allauth.account.utils import filter_users_by_username` followed
by `filter_users_by_username(...)` resolves to `allauth.account.utils.filter_users_by_username`.

**Textual clause.** For the Python-2 / Fissix path the call records bare source text; there the
package is pinned by the **file's own import** instead of by the signature. Not exercised here
(all files are Python 3), but `app/decoy.py` demonstrates its gate: a bare local call named the
same as a CVE method is rejected because the file imports no matching package root.

## Files and what each exercises

| File | Call | Extractor `resolvedSignature` | Engine verdict |
|---|---|---|---|
| `app/accounts.py` `find_by_username` | `filter_users_by_username(...)` | `allauth.account.utils.filter_users_by_username` | ✅ **reachable** — `cve_used` fires |
| `app/accounts.py` `find_by_email` | `filter_users_by_email(...)` | `allauth.account.utils.filter_users_by_email` | ✅ **reachable** — `cve_used` fires |
| `app/documents.py` `version_path` | `docver_path(...)` | `papermerge.core.pathlib.docver_path` | ✅ **reachable** — `cve_used` fires |
| `app/decoy.py` via `app/shadow.py` | `filter_users_by_username(...)` | `app.shadow.filter_users_by_username` | ❌ root is `app`, not `allauth` — precision control |
| `app/decoy.py` local def | `filter_users_by_email(...)` | `filter_users_by_email` | ❌ bare name, no `allauth.` prefix; textual clause rejects it (no matching import) |
| `app/decoy.py` via `app/shadow.py` | `docver_path(...)` | `app.shadow.docver_path` | ❌ root is `app`, not `papermerge` — precision control |

`app/views.py` wires the three reachable calls to Django view functions (`lookup_username`,
`lookup_email`, `document_version`) so they sit on a realistic request path.

## Expected pipeline result

- SCA flags `django-allauth@65.19.3` and `papermerge-core@3.5.3`.
- Reachability: **USED** — `cve_used` fires for the allauth and papermerge CVEs, with
  `cve_use_site` pointing at the `filter_users_by_username` / `filter_users_by_email` calls in
  `app/accounts.py` and the `docver_path` call in `app/documents.py`.
- The three `app.shadow.*` / local-`filter_users_by_email` calls in `app/decoy.py` are **not**
  attributed to either CVE.

## Empirically confirmed facts

Running the real extractor (`moole-sast-python-extractor-v2`) on this repo produced these
`call.facts` rows (nodeId, …, resolvedSignature, resolutionStatus):

```
22  … filter_users_by_username  … allauth.account.utils.filter_users_by_username   0   <- reachable
40  … filter_users_by_email     … allauth.account.utils.filter_users_by_email      0   <- reachable
121 … docver_path               … papermerge.core.pathlib.docver_path              0   <- reachable
82  … filter_users_by_username  … app.shadow.filter_users_by_username              1   <- control
84  … filter_users_by_email     … filter_users_by_email                            1   <- control
86  … docver_path               … app.shadow.docver_path                           1   <- control
```

## Run the extractor locally

```
MOOLE_OUTPUT_ROOT=/tmp/out python -m moole_pyfacts.job \
  --source <path-to-this-repo> --output-name allauth-papermerge-reachability-demo \
  --org-id o --scan-source WEB --scan-id s1 --language python
grep -E 'allauth|papermerge|shadow' /tmp/out/o/allauth-papermerge-reachability-demo/WEB/s1/python/call.facts
```
