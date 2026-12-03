# ScamGraph AI — Architecture Decisions

## Why a Monorepo?

Keeping frontend and backend in one repository simplifies Docker Compose
orchestration, CI/CD, and dependency tracking for a project of this size.

## ML in JVM instead of Python microservice

Smile (Statistical Machine Intelligence and Learning Engine) and Weka run
natively in the JVM, eliminating a second runtime dependency and an inter-service
HTTP hop. Models are:
- Trained once at startup from `src/main/resources/seed/messages.csv` and `urls.csv`.
- Serialised to `MODEL_DIR` (default `./models/`) so subsequent restarts are fast.
- Re-trained if the serialised files are absent or stale.

## Fraud Graph Design

Nodes are `IndicatorNode` records (a URL, domain, phone, UPI ID, or IP).
Edges are `IndicatorEdge` records linking two nodes that co-appeared in the
same report. Edge weight counts co-occurrence frequency.

Connected components are computed server-side using Union-Find (O(n α(n)))
and exposed as "Fraud Clusters". The frontend renders them with Cytoscape.js.

## Duplicate Report Detection

Before persisting a new community report, the backend:
1. Extracts all indicators from the submitted text.
2. Queries existing reports that share ≥ 1 indicator.
3. If a report with the same SHA-256 content hash already exists, it returns
   `409 Conflict` with a link to the existing report.
4. Otherwise it links the new report into existing cluster(s).

## Phone Masking

Phone numbers are masked at the service layer before being written into any
DTO returned from the API. The raw number is stored server-side only and is
never returned to non-ADMIN callers.

## JWT

Tokens are signed with HMAC-SHA256 using a 256-bit secret from `JWT_SECRET`.
The secret must be ≥ 32 characters in production. The token carries the
user ID, email, and role(s) as claims. Expiry defaults to 24 hours.
