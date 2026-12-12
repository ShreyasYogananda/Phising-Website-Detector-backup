# PhishGuard AI - Explainable Phishing Risk Checker

Paste a web address and PhishGuard tells you whether it looks like phishing, **why**, and **which part of the address you would really be visiting**. It combines a transparent rule engine with a machine-learning ensemble, and it reports honest accuracy numbers measured on data the model never saw.

## What it does

- **One verdict and its reason.** The URL detector combines a gradient-boosting model and a character-pattern model with 16 rules. The URL score uses 80% ML and 20% rules, with a critical-rule floor and a trusted-brand-domain cap. Page availability and HTML findings determine the final verdict alongside this score.
- **Explains itself.** Every verdict lists the rules that fired, the features that pushed the model's score up or down, and a URL anatomy strip that highlights the registered domain, `@` disguises and brand-in-subdomain tricks.
- **Honest evaluation.** The benchmark tab shows precision, recall, F1, false-alarm rate (with 95% confidence intervals), confusion matrices, error rates per data source, and real mistakes with root causes, on two test sets: held-out *domains* and *older phishing campaigns*.
- **Page inspection.** The app checks the HTML already fetched from the destination. The optional detailed check also compares the brand named on a password page with its domain.
- **Final URL before prediction.** Bare names start at HTTPS. The checker follows up to three validated redirects and can try the www host for an unavailable bare apex. The report shows the final address used by both detectors. If DNS succeeds but the page cannot be reached, the URL can still be scored offline.
- **Did you mean?** For an unresolved or likely misspelled name, an optional web search supplies similar domains. Each suggestion must pass public DNS, HTTPS certificate, same-domain redirect, detector and available age checks. If search is unavailable or yields no verified result, the checker tries locally ranked alternatives. Suggestions appear separately from the submitted address.
- **Subpage verification.** For reachable parents, the app checks up to 30 depth-one internal links, prioritizes account/payment/help pages, honors robots.txt, and identifies third-party links in the reason column.
- **Extractive page description.** A category and short page-derived summary use metadata, headings, and visible text. Unreachable pages are described as unavailable; no LLM key is needed.

## Results (held-out test, 996 links)

| Detector | F1 | Precision | Recall | False-alarm rate |
| --- | --- | --- | --- | --- |
| Rule engine | 0.66 | 0.69 | 0.63 | 29.5% |
| ML ensemble | 0.94 | 0.95 | 0.93 | 4.7% |
| Hybrid (shown in app) | 0.94 | 0.94 | 0.94 | 6.2% |

On older campaigns the hybrid scores F1 0.95. Both ML branches now treat an empty HTTP path as a slash during training and prediction. Previously the same GitHub homepage scored 79/100 without a slash and 2/100 with one. The retrained detector scores both 10/100.

Running the offline evaluation on the same checked-in splits gives the following hybrid accuracies. These scores measure URL classification only. Web resolution, suggestions and page inspection are covered by mocked tests.

| Evaluation split | Before | After |
| --- | ---: | ---: |
| Held-out domains (996 URLs) | 95.58% | 93.98% |
| Older campaigns and benign controls (1,580 URLs) | 95.44% | 92.66% |

See the *How well it works* tab or `evaluation/evaluation_results.json` for everything, including the limitations below.

## What changed in v2

| Area | Before | Now |
| --- | --- | --- |
| Data | ~1,550 template-generated URLs labelled as PhishTank/Tranco; model scored 100% (meaningless) | ~6,500 URLs: real phishing from Phishing.Database, real long-tail benign URLs, plus curated benign; splits grouped by registered domain; separate older-campaign test |
| Bias controls | none | per-host / per-domain / per-platform caps; scheme and "has path" decorrelated from the label |
| Features | 21 | 41 (public-suffix aware, token-based brand matching, typosquat/homoglyph, embedded URLs, entropy, ...) |
| Model | Random Forest | Gradient boosting + character n-gram model, calibrated on validation data |
| Rules | 11 | 16, thresholds tuned on validation data |
| Page sandbox | literal-IP check only | DNS-resolution check on every hop, manual redirect validation, scheme allow-list |
| API | single endpoint | input validation, `/api/batch`, `/api/health`, error handling |
| UI | dark SOC dashboard, out of sync with the model | rebuilt light/dark-aware "evidence report" UI with URL anatomy, accessible tabs, mobile layout |
| Tests | 7 | 30 (API, detection quality, SSRF, DNS suggestions, subpages and page descriptions) |

## Limitations (please read)

- The legitimate side of the corpus is partly synthetic (well-known domains with generated paths) and partly an older public corpus, so false-positive rates on today's real traffic may be higher than reported.
- URL-only analysis cannot see page content. Phishing on a compromised legitimate site, or via an open redirect on a trusted domain, can look normal.
- Phishing infrastructure changes quickly. Rebuild the dataset and retrain regularly.

## Project layout

```text
app.py                 FastAPI app, API routes, feature dictionary
run.py                 Starts the server on http://127.0.0.1:8000
train_model.py         Trains models/trained_model.joblib from data/train.csv (calibrated on val.csv)
evaluate_cli.py        Re-runs the benchmark, writes evaluation/evaluation_results.json
data/dataset_builder.py  Downloads feeds into data/cache/ and builds train/val/test/ood_test.csv
features/extractor.py  41 features + URL anatomy
models/                rule_based.py, ml_detector.py, explainer.py (score blending), trained_model.joblib
evaluation/evaluator.py  Metrics, confidence intervals, per-source errors, error mining
analyzer/domain_checker.py DNS/HTTPS existence, SSRF-safe redirects, Tranco/WHOIS evidence and suggestions
analyzer/link_crawler.py  Depth-one robots-aware subpage inspection and page red flags
analyzer/verdict.py       Shared verdict and reason for each inspected page
analyzer/site_describer.py Extractive page description and category
analyzer/page_analyzer.py  Optional isolated page inspection
templates/, static/    UI
tests/test_pipeline.py 20 automated tests
```

## Run it

```bash
pip install -r requirements.txt
python run.py                      # open http://127.0.0.1:8000
```

### Local Tranco list (for verified suggestions)

This repository does not include the Tranco CSV. Put a Tranco export with
`rank,domain` columns at `data/tranco.csv`, or point `TRANCO_CSV_PATH` at the
file. You can also point it directly at the project raw.csv. Only legitimate Tranco rows with a positive rank supply popularity evidence. In Windows PowerShell, run this before starting the app:

```powershell
$env:TRANCO_CSV_PATH = Join-Path $env:USERPROFILE "Downloads/ds/raw.csv"
```

Download and extract the two-column CSV from [Tranco](https://tranco-list.eu/) or use the project CSV as shown above. Restart the app after changing the environment. The UI reports an unavailable list if the file is missing or contains no usable ranks. An unranked domain and an unknown WHOIS age each contribute zero points.

To enable web search, set the following variable in the same PowerShell session before starting the server. Only the hostname is included in the query. URLs returned by the provider are treated as candidates and checked locally. [Brave Web Search API](https://api-dashboard.search.brave.com/documentation/services/web-search)

~~~powershell
$env:BRAVE_SEARCH_API_KEY = "your-search-api-key"
python run.py
~~~

The final page supplies a two- or three-sentence description when it provides enough text. With sparse text, the checker gives only the available facts. For unreadable pages it explains why a description is unavailable.

Illustrative response for a missing domain (a candidate appears only if every
verification check passes; the rank below is a placeholder for your local list):

```text
netgame.edu does not resolve in DNS, so phishing prediction was skipped.
Did you mean https://netgame.com/ (high confidence; Tranco #<rank>)
Reason: Tranco rank, validated HTTPS certificate, and WHOIS age when available.
```

### Request flow

The app follows validated redirects and evaluates the landing URL, certificate, Tranco rank and registration age. A change of registered domain alone adds no risk. The original URL and destination stay visible. Suggested alternative domains still have to remain on their own registered domain.

| Final verdict | What determines it |
| --- | --- |
| Could not verify | DNS failure, timeout, blocked access, robots exclusion, HTTP error, empty response or non-HTML file. When the URL itself scores at least 65, the explanation retains the warning even when the page is unavailable. |
| High risk | An inspectable page with a URL score of at least 65 or a high-severity finding, such as a credential form that posts to another domain. |
| Suspicious | A URL score from 35 to 64 or at least two distinct medium warnings, unless a high-risk finding takes priority. |
| Likely safe | A verified HTTPS destination with a successful HTML response, a URL score below 35 and at most one medium warning. An internal page also requires a verified parent. |

A JavaScript navigation, meta refresh, hidden iframe or link-text mismatch counts as a medium warning. One warning appears as a note. Repeated instances of the same warning count once. JavaScript equality comparisons do not count as navigation.

Verification gives 3 points for valid TLS, 1 for HTTP 2xx, 3 for Tranco membership, 2 for registration age of at least 90 days, 2 for an institutional suffix and 2 for a low URL score. The first two checks plus a low URL score supply the required 6 points. Missing rank or age is neutral. A known young domain, IP host or missing TLS prevents a positive verification. Stronger URL and page warnings still apply.

For sparse or JavaScript-built menus, the crawler tries sitemap.xml and up to two child sitemaps before probing common paths. It checks up to 30 internal addresses, respects robots.txt and reports how many were attempted. The crawler inspects direct responses at depth one and leaves further redirects and third-party pages unverified.

The file data/tranco.sample.csv illustrates the expected format with fictional ranks.

```mermaid
flowchart TD
  A[Input] --> B{DNS resolves?}
  B -- No --> C[Skip inference and check alternatives]
  B -- Yes --> D[HTTP and TLS checks]
  D --> E[Score final URL and weigh parent evidence]
  E --> F[Final verdict and reason]
  D --> G[Discover links on reachable pages]
  G --> H[Individual URL and content checks]
  F --> H
  G --> I[Description from page and About text]
```

Other commands:

```bash
python -m pytest -q tests          # or: python -m unittest discover -s tests
python evaluate_cli.py             # recompute the benchmark
python data/dataset_builder.py     # re-download feeds and rebuild the splits (~75 MB, needs internet)
python train_model.py              # retrain after rebuilding the data
```

## API

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/analyze` | `{"url": "...", "enable_page_analysis": false}` returns one unified_verdict and reason, domain evidence, suggestions, description and subpage checks |
| POST | `/api/batch` | `{"urls": [...]}` (max 25) returns verdict, reason and URL score per URL |
| GET | `/api/evaluation` | Stored benchmark |
| POST | `/api/evaluation/recalculate` | Recompute the benchmark from the CSVs |
| GET | `/api/samples` | Demo URLs |
| GET | `/api/features/dictionary` | All 41 features |
| GET | `/api/health` | Status, version, model info |

Interactive docs: `/docs`.

## Security notes

Domain verification and subpage checks make outbound requests to user-entered or derived candidate hosts. Only http/https and standard ports are accepted; every request and redirect is checked against loopback, private, link-local, carrier-grade NAT and reserved ranges before connecting; timeouts and a 512 KB response cap apply; HTTPS certificate validation stays enabled; scripts are never executed. The subpage crawler is depth one, limited to 30 links, and honors fetched robots.txt rules. A DNS-rebinding race between lookup and connect remains theoretically possible, so deploy the service without access to sensitive internal networks. Tranco rank, DNS existence, age and TLS do not guarantee that all content is legitimate. The UI builds dynamic content with `textContent`, so URLs and API responses are never interpreted as HTML.

## Tests

```bash
python -m pytest -q tests
```

The network-related tests mock DNS and HTTP responses. They cover an unresolved
`netgame.edu` with a verified `netgame.com` candidate, typosquat suggestions,
safe and suspicious subpages, external payment gateways, unreachable pages,
and refusal to infer a page description when content is unavailable.

## Reference

Phishing detection through URL-based hybrid machine learning, IEEE Access, 2023.
