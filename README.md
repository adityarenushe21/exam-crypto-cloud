# ExamVault: Secure Examination Paper Distribution and Audit System

B.Tech capstone project, MIT World Peace University, Pune. Every member is responsible for their module and presents it.

Guide: **Shital Kakad**.

## License

[MIT](LICENSE) © 2026 Aditya Renushe (blockchain module with Harsh Kapile).
Security issues: see [SECURITY.md](SECURITY.md).

Exam papers are encrypted with **post-quantum cryptography** and can be opened only when two things
are true: the **release time has passed**, and **3 of 5 custodians have approved on a blockchain**.
Every action goes into a **signed, tamper-evident audit log**. An **AI threat detector** watches that
log, and an **administrator dashboard** is where alerts are reviewed and access is controlled.

> This is a student prototype. It has not had a security audit and is not a production system.

📄 **Full project report:** [docs/REPORT.md](docs/REPORT.md) · ▶️ **How to run:** [section 14](#14-how-to-run) · 📚 **Every algorithm explained, one runnable file each:** [extra/](extra/README.md) · ✅ **Proof of every test case + comparisons:** [extratest/](extratest/README.md) · 📖 **30 reference papers (80% from 2022+):** [research_papers/](research_papers/README.md)

![How it works: live view](control_center/docs/screenshots/05_admin_overview.png)

**Quick start: one command** (full guide in [section 14](#14-how-to-run)):

```bash
git clone https://github.com/adityarenushe21/exam-crypto-cloud.git && cd exam-crypto-cloud
./start.sh                  # Linux / macOS / AWS EC2      (Windows PowerShell: .\start.ps1)
```

Open **http://127.0.0.1:8000** and use the one-click demo sign-in buttons. The script creates the
Python environment, the post-quantum keys, the demo accounts and the AI model on first run.
Options: `--real-chain` (a real Ethereum node with the smart contracts), `--s3 BUCKET` (Amazon S3),
`--reset` (clean demo), `--bg` (keep running in the background on a server).

![Security view of one paper](control_center/docs/screenshots/04_officer_released.png)

---

## Contents

1. [Architecture at a glance](#1-architecture-at-a-glance)
2. [Components](#2-components)
3. [How a paper is sealed](#3-how-a-paper-is-sealed)
4. [How a paper is released](#4-how-a-paper-is-released)
5. [Cryptographic design](#5-cryptographic-design)
6. [Data formats](#6-data-formats)
7. [Audit log, anchoring and AI monitoring](#7-audit-log-anchoring-and-ai-monitoring)
8. [Access control](#8-access-control)
9. [Trust boundaries and threat model](#9-trust-boundaries-and-threat-model)
10. [Repository layout](#10-repository-layout)
11. [APIs](#11-apis)
12. [Technology stack](#12-technology-stack)
13. [Testing](#13-testing)
14. [How to run](#14-how-to-run): setup, tests, demo, real blockchain, S3, CLI, configuration, troubleshooting
15. [Honest status and limitations](#15-honest-status-and-limitations)
16. [Team](#16-team)

---

## 1. Architecture at a glance

```mermaid
flowchart LR
  U[Browser dashboard] -->|login, upload, release, review| CC
  subgraph CC["controlcenter server (one Python process)"]
    AUTH["control_center · access control<br/>accounts, MFA, sessions,<br/>restrictions, alert review"]
    API["core_crypto · examcrypto API<br/>ML-KEM-768 + HKDF + AES-256-GCM<br/>SHA3-256 + ML-DSA-65"]
    AI["ai_detection · AI watcher<br/>rules + Isolation Forest + Random Forest"]
  end
  API -->|ciphertext + signed manifest| ST[(local disk / private S3)]
  API -->|signed, hash-chained events| LOG[(audit log JSONL)]
  AUTH -->|login + admin events| LOG
  LOG --> AI -->|alerts| AUTH
  API <-->|register paper, check RELEASED| GW["blockchain · chain gateway (Node, :8546)"]
  API -->|anchor event batches| GW
  AI -->|HIGH alerts, pseudonymised| GW
  GW <--> BC["OrgRegistry · ExamVault · AuditAnchor<br/>(Solidity on Hardhat / Ethereum)"]
  C[5 custodians] -->|approve 3-of-5 after release time| BC
```

Four modules sit in one repository. In normal use one Python process (`controlcenter serve`) hosts
the dashboard, the login and admin API, the paper API, and the AI watcher thread. The blockchain sits
behind a small Node gateway, so Python never holds an Ethereum private key.

**Release rule.** Every check below must pass, in this order. The first failure stops the release
(fail closed). The contract itself accepts custodian approvals only once the *block time* has
passed the release time, so a wrong server clock alone cannot open a paper:

> right role → manifest is well formed → signer is the trusted key → ML-DSA signature valid → stored
> ciphertext matches the **signed** SHA3-256 digest → **signed** release time has passed →
> **ExamVault reports `RELEASED` (3 of 5 custodians)** and the on-chain hash matches → **only then** is the ML-KEM private key unlocked to decrypt.

## 2. Components

| Folder | Module | What it does | Team member | Tests |
|---|---|---|---|---|
| [`core_crypto/`](core_crypto/README.md) | **examcrypto** | Secure upload, post-quantum hybrid encryption, write-once storage (local or S3), release service, REST API, signed audit events | Aditya | 121 Python |
| [`blockchain/examvault/`](blockchain/examvault/README.md) | **Blockchain integrity** | Smart contracts `OrgRegistry`, `ExamVault` (k-of-n custodian release, freeze or revoke), `AuditAnchor` (Merkle batches, risk flags); chain gateway; ChronoSeal JS crypto library | Harsh | 27 Hardhat, 12 gateway, 7 crypto |
| [`ai_detection/`](ai_detection/README.md) | **threatdetect** | Turns audit events into features, scores them with rules + Isolation Forest + Random Forest, and explains each alert. Stores alerts append-only and flags HIGH alerts on-chain under a pseudonym | Ansh | 31 Python |
| [`control_center/`](control_center/README.md) | **controlcenter** | Accounts, scrypt passwords, TOTP MFA, lockout, sessions, restrictions, alert review, admin API, dashboard, one-process server | Nayan | 35 Python + 25 browser checks |

```mermaid
flowchart TB
  subgraph control_center["control_center/controlcenter"]
    server --> admin_api --> auth
    auth --> users & sessions & restrictions & totp & passwords
    server --> web["web/ (index.html, app.js, style.css)"]
  end
  subgraph core_crypto["core_crypto/examcrypto"]
    api --> service --> pipeline
    pipeline --> kem & kdf & aead & hashing & signatures & manifest
    service --> storage & blockchain & events & keystore & authz
  end
  subgraph ai_detection["ai_detection/threatdetect"]
    watcher --> features --> scoring
    scoring --> rules & model
    watcher --> alerts & chainflag
  end
  subgraph blockchain["blockchain/examvault"]
    gateway["blockchain/gateway (core.js, server)"] --> contracts["contracts/*.sol"]
    chronoseal["packages/crypto (ChronoSeal)"]
  end
  server --> api
  server --> watcher
  auth -->|authenticator hook| api
  blockchain -->|HTTP JSON| gateway
  chainflag -->|HTTP JSON| gateway
```

## 3. How a paper is sealed

```mermaid
sequenceDiagram
  autonumber
  actor EA as Exam authority
  participant CC as controlcenter (auth)
  participant EC as examcrypto
  participant ST as Storage (disk/S3)
  participant GW as Chain gateway
  participant EV as ExamVault contract
  participant LOG as Audit log
  EA->>CC: POST /api/v1/papers (PDF, exam_id, release_at_utc) + session
  CC->>CC: session valid? role exam_authority? not restricted?
  CC->>EC: authenticated request
  EC->>EC: ML-KEM-768 encapsulate to release public key → shared secret
  EC->>EC: HKDF-SHA-256(shared secret, random salt, info=paper id+version) → AES key
  EC->>EC: AES-256-GCM encrypt (fresh 96-bit nonce, AAD = ids + release time)
  EC->>EC: SHA3-256(ciphertext), build manifest, ML-DSA-65 sign
  EC->>ST: write-once ciphertext.bin + manifest.json (plaintext is never stored)
  EC->>GW: POST /papers/seal (paperId, masterHash, release time, 5 custodians, k=3)
  GW->>EV: sealPaper(...)
  EV-->>GW: tx hash, block
  EC->>LOG: UPLOAD event (hash-chained, ML-DSA signed)
  EC-->>EA: 201 paper_id, status SEALED, blockchain_status ANCHORED
```

If the chain is down at upload time, the paper is still stored, with `blockchain_status: PENDING`.
`POST /papers/{id}/anchor` sends the registration again later. A paper that is not registered on
the chain can **never** be released.

## 4. How a paper is released

```mermaid
sequenceDiagram
  autonumber
  actor RO as Release officer
  actor CU as Custodians (5)
  participant EV as ExamVault
  participant EC as examcrypto
  participant KS as Keystore
  CU->>EV: approveRelease(paperId) (contract rejects it before releaseTime)
  Note over EV: 3rd approval → status RELEASED
  RO->>EC: POST /papers/{id}/release
  EC->>EC: role · manifest schema · trusted signer · ML-DSA verify
  EC->>EC: SHA3-256(stored ciphertext) == signed digest?
  EC->>EC: now ≥ signed release_at_utc?
  EC->>EV: getPaper(paperId) via gateway
  EV-->>EC: status, masterHash, approvals, chain time
  EC->>EC: RELEASED? masterHash == signed digest? not frozen/revoked?
  EC->>KS: unlock ML-KEM private key (scrypt-stretched passphrase)
  EC->>EC: decapsulate → HKDF → AES-GCM decrypt (tag checks AAD too)
  EC-->>RO: 200 application/pdf
```

The error codes are specific, so the dashboard and the AI can tell probing apart from honest mistakes:

| HTTP | Examples |
|---|---|
| 401 / 403 | `AUTH_REQUIRED`, `ROLE_NOT_ALLOWED`, `ACCOUNT_RESTRICTED` |
| 422 | `SIGNATURE_INVALID`, `UNTRUSTED_SIGNER`, `CIPHERTEXT_DIGEST_MISMATCH`, `DECRYPTION_AUTHENTICATION_FAILED`, `CHAIN_RECORD_MISMATCH` |
| 423 | `RELEASE_TIME_NOT_REACHED`, `CHAIN_NOT_RELEASED`, `CHAIN_PAPER_BLOCKED` |
| 503 | `CHAIN_UNAVAILABLE`, `STORAGE_UNAVAILABLE` (fail closed: nothing is released) |

Custodians can also **freeze** or **revoke** a paper on-chain. A k-of-n proposal does this, for
example when a leak is suspected. Release is then refused with `CHAIN_PAPER_BLOCKED`.

## 5. Cryptographic design

"Option A" uses only standardised algorithms:

| Purpose | Algorithm | Standard | Why |
|---|---|---|---|
| Key encapsulation | **ML-KEM-768** | NIST FIPS 203 | Post-quantum; a harvest-now-decrypt-later attacker cannot open papers later |
| Key derivation | **HKDF-SHA-256** | RFC 5869 | Binds the AES key to the paper id and version (`info`) and a random salt |
| Content encryption | **AES-256-GCM** | NIST SP 800-38D | Authenticated encryption; AAD binds the public metadata (ids, release time) |
| Integrity hash | **SHA3-256** | NIST FIPS 202 | Ciphertext digest; also the on-chain `masterHash` |
| Signatures | **ML-DSA-65** | NIST FIPS 204 | Post-quantum signatures on manifests and audit events, with separate keys |
| Key-file protection | **scrypt** (N=2¹⁵, r=8, p=1) → PKCS#8 PBES2 | RFC 7914 | Slows down passphrase guessing if the key folder is stolen |
| Passwords | **scrypt** + per-user salt | RFC 7914 | Dashboard accounts |
| MFA | **TOTP** (HMAC-SHA1, 30 s, ±1 step, replay-blocked) | RFC 6238 | Works with standard authenticator apps |

```mermaid
flowchart LR
  PK[Release ML-KEM-768 public key] --> ENC[Encapsulate]
  ENC --> SS[shared secret 32 B] & KC[KEM ciphertext 1088 B]
  SS --> HK["HKDF-SHA-256<br/>salt: random 32 B<br/>info: protocol|v1|paper_id|version"]
  HK --> K[AES-256 key]
  PDF[PDF plaintext] --> GCM["AES-256-GCM<br/>nonce: random 12 B<br/>AAD: ids + exam_id + release_at"]
  K --> GCM --> CT[ciphertext + 16 B tag]
  CT --> H[SHA3-256] --> D[digest]
  KC & D & meta[metadata] --> M[manifest] --> SIG["ML-DSA-65 sign<br/>context: exam-crypto-cloud/manifest/v1"]
```

**How this differs from the original PPT plan.** The plan named AES-256, SHA-256 and RSA. RSA and
ECDSA can be broken by a large quantum computer, and an exam archive must stay confidential, so we
moved to the NIST post-quantum standards from 2024. AES-256 stays because it is quantum-resistant at
this key size. The ChronoSeal library (AES-256-GCM, Shamir secret sharing, Merkle trees,
RSA-OAEP, ECDSA) is kept as a tested alternative design. The integrated system uses Option A.

## 6. Data formats

**Storage layout** (write-once; the same keys are used locally and on S3):

```
papers/<paper_id>/v<version>/ciphertext.bin     AES-GCM ciphertext + tag
papers/<paper_id>/v<version>/manifest.json      {"manifest": {...}, "signature_b64": "..."}
events/events.jsonl                             signed, hash-chained audit events
access/restrictions.jsonl                       append-only restriction history
alerts/alerts.jsonl                             append-only alert history
```

**Manifest v1** (strict schema; unknown or missing fields are rejected):
`schema_version, paper_id, paper_version, exam_id, created_at_utc, release_at_utc, content_type,
plaintext_size, kem_algorithm, recipient_key_id, kem_ciphertext_b64, kdf_algorithm, hkdf_salt_b64,
hkdf_info, aead_algorithm, aes_gcm_nonce_b64, aad, hash_algorithm, ciphertext_sha3_256_hex,
signature_algorithm, signature_context, signer_key_id`

**Audit event**: `event_id`, `event_type`, `timestamp_utc`, `source_component`, `request_id`,
`actor_id`, `actor_role`, `result`, `reason_code`, paper fields (`paper_id`, `paper_version`,
`exam_id`, digests) and admin fields (`action`, `target_actor_id`, `alert_id`), plus the chain
fields `seq`, `prev_hash`, `event_hash`. The `event_hash` is SHA3-256 of the canonical JSON, and an ML-DSA-65 signature is made with the
**audit** key, which is separate from the manifest key.

**On-chain paper record** (ExamVault): `paperId = keccak256("<paper_id>:v<n>")`, `masterHash`
(the SHA3-256 digest), `manifestRoot`, `releaseTime`, custodian set, threshold, status
(`SEALED → RELEASED`, or `FROZEN` / `REVOKED`).

## 7. Audit log, anchoring and AI monitoring

```mermaid
flowchart LR
  E[Every API/login/admin action] --> L["events.jsonl<br/>seq · prev_hash · event_hash · ML-DSA sig"]
  L -->|"verify chain + signatures first"| W[AI watcher]
  W --> F["18 features per event<br/>(per-actor sliding windows)"]
  F --> R[8 rules] & IF[Isolation Forest] & RF[Random Forest]
  R & IF & RF --> S["risk = max(rule, 100·P_rf, 65·anomaly)"]
  S -->|≥40 MEDIUM / ≥70 HIGH| A[alerts.jsonl + exact explanation]
  A --> D[Dashboard: review, close with note, restrict user]
  A -->|HIGH only| P["AuditAnchor.flagRisk<br/>(HMAC-SHA3 pseudonym, no names on-chain)"]
  L -->|batches| AN["AuditAnchor.anchorBatch<br/>Merkle root of event hashes"]
```

- **Tamper evidence.** Changing, deleting or reordering any event breaks the hash chain or a
  signature, and `GET /events/verify` reports the first bad `seq`. Batches anchored on-chain mean
  that even an administrator who rewrites the whole file is detected.
- **Detectors.** Rules catch known patterns, for example `INTEGRITY_FAILURE`,
  `AUTH_FAILURE_BURST`, `EARLY_RELEASE_PROBING`, `ROLE_PROBING`, `BLOCKED_PAPER_ACCESS` and
  `OFF_HOURS_BULK_ACCESS`. The Random Forest learns labelled patterns. Isolation Forest catches
  unusual behaviour that nobody labelled, but it is capped at MEDIUM so it can never trigger a
  restriction by itself.
  A HIGH alert (restriction recommended, flagged on-chain) also needs at least one rule to agree:
  when only the learned models fire, the score is capped at 69 (MEDIUM, review only).
- **Explanations.** The PPT planned SHAP. We use **exact** explanations instead: which rules fired,
  plus the Random Forest's decision-path feature contributions. These are exact for tree models, and
  they avoid a heavy dependency.
- **Humans decide.** HIGH means `TEMPORARY_RESTRICT` is *recommended*. An administrator reviews
  the alert and can apply a restriction from the alert in one click. Closing an alert requires a note.

## 8. Access control

| Role | Can |
|---|---|
| `exam_authority` | upload papers and new versions; view status |
| `release_officer` | release a paper (only once every check passes) |
| `admin` | manage users, restrictions and alerts; anchor events; view everything |
| `auditor` | read-only: events, verification, alerts, papers |

- Passwords: scrypt with a password policy. MFA: TOTP, with each code usable only once.
- **Lockout**: 5 failures in 15 minutes lock the account for 15 minutes. An unknown user gets the
  same error and timing as a wrong password, so attackers cannot discover usernames.
- **Sessions**: random tokens, stored only as SHA-256 hashes. They expire after 30 minutes idle or
  8 hours in total. Logout and restriction revoke them.
- **Restrictions**: append-only and they can expire. They are checked on **every request**, not
  only at login. An admin cannot restrict themselves or the last other active admin.
- **Dashboard**: vanilla JS with a strict Content-Security-Policy (no inline script) and
  `textContent` only, so no HTML injection is possible.

## 9. Trust boundaries and threat model

```mermaid
flowchart TB
  subgraph T1["Trusted: server host"]
    KS[(keys: ML-KEM + ML-DSA, scrypt-protected)]
    APP[controlcenter + examcrypto + watcher]
  end
  subgraph T2["Semi-trusted: storage (disk / S3)"]
    OBJ[(ciphertext + signed manifests)]
  end
  subgraph T3["Trust-minimised: blockchain"]
    CHAIN[(ExamVault / AuditAnchor)]
  end
  subgraph T4["Untrusted: network & browsers"]
    USERS[users, attackers]
  end
  USERS -->|HTTPS in production, sessions + MFA| APP
  APP --> OBJ
  APP --> CHAIN
  APP --- KS
```

| Threat | Mitigation | Tested by |
|---|---|---|
| Stolen storage bucket or disk | Only ciphertext is stored; the key is never in storage | pipeline tests, S3 fake-client tests |
| Tampered ciphertext or manifest | SHA3 digest inside the ML-DSA-signed manifest; GCM tag | insider-attack tests |
| Insider re-signs a manifest with their own key | Trusted signer key id is pinned; `UNTRUSTED_SIGNER` | `test_attacker_resigns_*`, `test_*_resigned` |
| Early release (clock or insider) | Signed release time **and** k-of-n custodian approval on-chain; chain time checked | chain-rule tests, real Hardhat run |
| Single rogue custodian or admin | 3-of-5 threshold; admin role cannot release | Hardhat tests, API role tests |
| Swapping the paper after sealing | On-chain `masterHash` must equal the signed digest | `CHAIN_RECORD_MISMATCH` tests |
| Audit log edited after the fact | Hash chain + ML-DSA signatures + on-chain Merkle anchors | audit-chain tests |
| Password guessing / credential stuffing | scrypt, lockout, TOTP, AI `AUTH_FAILURE_BURST` | controlcenter tests, mutation tests |
| Stolen session token | Hashed at rest, idle and absolute expiry, revoked on restriction | session tests |
| Stolen key folder | scrypt-stretched passphrase (N=2¹⁵) before PKCS#8 encryption | `test_passphrase_is_scrypt_stretched` |
| Future quantum attacker | ML-KEM-768 and ML-DSA-65 | — (by design) |

**Out of scope:** leaks after a legitimate release (photos of a printed paper), a fully compromised
server host while it is running, and side channels. As the PPT said, the system reduces risk inside
the digital workflow. It does not claim to stop leaks outside it.

## 10. Repository layout

```
exam-crypto-cloud/
├── README.md                     ← you are here (architecture)
├── docs/REPORT.md                ← full capstone report
├── start.sh / start.ps1          ← one command: setup + (real chain) + server + dashboard
├── run_all_tests.py              ← runs every suite, prints PASS/FAIL table
├── extra/                        ← every algorithm as a small runnable file + detailed explanation
│                                 crypto/, access_control/, blockchain/, ai/   (python extra/run_all.py)
├── extratest/                    ← proof of every test case (287) + six measured comparisons
├── research_papers/              ← 30 checked reference papers with notes + IEEE reference list
├── core_crypto/                       examcrypto: crypto, storage, release service, API, audit events
│   ├── examcrypto/               kem, kdf, aead, hashing, signatures, manifest, pipeline, service,
│   │                             storage, blockchain, events, keystore, authz, api, cli
│   ├── tests/                    121 tests      scripts/benchmark.py
│   └── docs/                     API_CONTRACT.md, AWS_S3_SETUP.md
├── blockchain/examvault/
│   ├── blockchain/contracts/     OrgRegistry.sol, ExamVault.sol, AuditAnchor.sol
│   ├── blockchain/gateway/       Node HTTP gateway (Python ↔ chain)
│   ├── blockchain/scripts/       setup-local, custodian-approve, custodian-freeze
│   └── packages/crypto/          ChronoSeal library
├── ai_detection/threatdetect/            schema, features, rules, model, scoring, watcher, alerts,
│                                 chainflag, synthetic, evaluate, cli   (+ reports/evaluation.md)
└── control_center/controlcenter/          passwords, totp, users, sessions, restrictions, auth,
                                  admin_api, server, cli, web/   (+ docs/screenshots/)
```

## 11. APIs

**Paper API** (examcrypto, `/api/v1`). Full contract: [core_crypto/docs/API_CONTRACT.md](core_crypto/docs/API_CONTRACT.md)

| Method | Path | Role |
|---|---|---|
| POST | `/papers` · `/papers/{id}/versions` | exam_authority |
| GET | `/papers/{id}` · `/papers/{id}/manifest` | authority, officer, admin, auditor |
| POST | `/papers/{id}/release` | release_officer |
| POST | `/papers/{id}/anchor` | exam_authority |
| GET | `/events` · `/events/verify` | admin, auditor |
| POST | `/events/anchor` | admin |

**Control-centre API** (controlcenter): `POST /auth/login|logout`, `GET /auth/me`,
`GET /dashboard/overview|papers`, `GET /alerts`, `POST /alerts/{id}/review|restrict`,
`GET|POST /access/users`, `POST /access/users/{u}/restrict|unrestrict`, `GET /access/restrictions`,
`GET /system/health`.

**Chain gateway** (Node, `:8546`): `POST /papers/seal`, `GET /papers/{id}/{v}`, `POST /audit/anchor`,
`GET /audit/last-seq`, `POST /risk/flag`, `GET /health` (network, block number, contract addresses);
`POST /dev/custodians/{id}/{v}/approve` exists **only** on a local Hardhat chain with
`GATEWAY_DEV_CUSTODIANS=1` (demo: plays the custodians with Hardhat's dev accounts).

**Security view and demo routes:** `GET /papers/{id}/inspect` evaluates every release check live
without decrypting, `GET /papers/{id}/ciphertext` returns the raw encrypted file (admin, auditor:
"what a thief would get"), `GET /system/architecture` lists where things run (EC2 instance, S3
bucket, chain, key ids). With `EXAM_DEMO_MODE=1` only: `/_demo/accounts`, `/_demo/quick-login`,
`/_demo/custodians/{id}/approve`, `/_demo/tamper/{id}`.

## 12. Technology stack

| Layer | Used | Planned in the PPT |
|---|---|---|
| Crypto | Python `cryptography` 46+ (ML-KEM, ML-DSA, AES-GCM, HKDF, scrypt), `hashlib` SHA3 | AES-256, SHA-256, RSA |
| API / server | Flask 3 (one process) | Node.js / Express |
| Frontend | Vanilla JS + CSS, strict CSP | React |
| Blockchain | Solidity 0.8.24, Hardhat, ethers v6, Node gateway | Solidity, Hardhat, Ganache |
| Storage | Local disk or AWS S3 (boto3, SSE-KMS/SSE-S3, write-once) | AWS S3 + KMS |
| AI | scikit-learn: IsolationForest, RandomForestClassifier | + SHAP |
| Data store | Append-only JSONL files (signed, hash-chained) | PostgreSQL |
| Testing | unittest, Hardhat/Mocha, node:test, Playwright (Chromium) | — |

The changes from the plan were deliberate. Each one is explained in the report, §5.6.

## 13. Testing

| Suite | Count | What it covers |
|---|---|---|
| core_crypto | 121 | pipeline, insider attacks, CLI, API and HTTP codes, chain rules, audit chain, S3 (fake client), gateway client, key protection, security view |
| ai_detection | 31 | features, rules, model, scoring, escalation, explanations, watcher, alert store, chain flags, night-time fairness |
| control_center | 35 | passwords, TOTP, lockout, sessions, restrictions, admin API, demo sign-in, end-to-end with examcrypto |
| blockchain Hardhat | 27 | contracts (19) + gateway against real contracts (8) |
| blockchain gateway unit / crypto | 12 / 7 | gateway logic incl. demo custodians / ChronoSeal |
| Browser | 25 checks | the whole demo in real Chromium (`control_center/scripts/browser_check.py`): seal, early release, custodians, release, tampering, AI alerts, audit, phone width, no JS errors |
| Mutation | 14 bugs | deliberate security bugs in controlcenter, all caught |

Run everything with `python run_all_tests.py`. Performance: `python core_crypto/scripts/benchmark.py`
(see the report for figures).

## 14. How to run

### 14.0 Prerequisites

| Need | Version | For |
|---|---|---|
| Python | 3.12 or newer (tested on 3.12, 3.13 and 3.14) | everything |
| Git | any | cloning and updates |
| Node.js | 18 or newer (LTS) | only for `--real-chain` and the blockchain test suites |
| AWS account | — | only for running on EC2 and S3 storage (14.5) |

### 14.1 Start everything with one command

**Linux / macOS / AWS EC2:**

```bash
./start.sh                          # simulated blockchain, local disk
./start.sh --real-chain             # + real Ethereum node (Hardhat), contracts, gateway
./start.sh --real-chain --s3 my-exam-bucket --reset --bg    # the full AWS demo, in the background
./start.sh --stop                   # stop a --bg run
```

**Windows PowerShell:** `.\start.ps1`, `.\start.ps1 -RealChain`, `.\start.ps1 -Reset`
(if PowerShell blocks scripts: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once).

What the script does, in order (every step is skipped when already done):

1. creates `.venv` and installs the Python packages;
2. creates the ML-KEM-768 / ML-DSA-65 keys and the four demo accounts. For the demo, the key
   passphrase is generated and kept in `.examvault/passphrase` (git-ignored), so restarts need no
   typing. **In production the passphrase is typed at start and never stored;**
3. with `--real-chain`: installs the Node packages, starts a Hardhat Ethereum node, deploys
   `OrgRegistry`, `ExamVault` and `AuditAnchor`, and starts the gateway with demo custodians;
4. with `--s3 BUCKET`: checks that the server can reach the bucket with its IAM role;
5. starts the server, the dashboard and the AI watcher on `http://127.0.0.1:8000` (this machine only).

Logs are in `.examvault/logs/`.

### 14.2 Run all tests

```bash
python run_all_tests.py             # core_crypto 121, ai_detection 31, control_center 35 - all PASS
python run_all_tests.py --hardhat   # + the blockchain suites (after npm install, see below)
```

For the blockchain suites: `cd blockchain/examvault/packages/crypto && npm install && cd ../../blockchain && npm install`.
**Expected:** crypto 7, gateway 12, Hardhat 27 (19 contract + 8 gateway).

Browser walkthrough (needs `pip install playwright` and `playwright install chromium`): start a fresh
demo with `./start.sh --reset`, then `python control_center/scripts/browser_check.py http://127.0.0.1:8000`
(25 checks, about 2 minutes).

### 14.3 Presenting the demo (about 5 minutes)

Open **http://127.0.0.1:8000**. Tip: use two browser tabs (each tab has its own sign-in), one for
the administrator and one for the role you are playing.

1. **How it works** (admin1): the live pipeline - where the server runs (AWS EC2 instance, region),
   where papers are stored (S3 bucket and its encryption), the blockchain (network, block number,
   contract address) and the key ids. Every value is read from the running system.
2. **Seal** (authority1 → Papers): *Generate sample paper*, Exam ID, release time **+2 min**,
   *Encrypt & seal*. The receipt shows the SHA3-256 fingerprint and the blockchain transaction.
3. **Security view** (click it on the paper): the six release checks evaluated live, the first bytes
   of the stored file (random-looking, about 8 bits of entropy per byte), where it is stored, the
   five algorithms with this paper's real values, and the on-chain record.
4. **Try to open it early** (officer1): click *Release* a few times. The checks run one by one and
   stop at "Release time reached" - *Too early*. *Approve as custodians* is refused too: the
   contract only accepts approvals after the release time (`TooEarly`).
5. **Release** (after the countdown): *Approve as custodians (demo)* - three custodian votes appear
   (with transaction ids on the real chain); *Release* - all checks turn green, the encrypted bytes
   and the decrypted `%PDF-` bytes are shown side by side, and the PDF opens.
6. **Tampering** (admin1): seal a second paper, *Simulate tampering* (one byte of the stored file is
   changed, as an insider could), approve it, and try to release it as officer1: the fingerprint
   check fails - **TAMPERING DETECTED**. Admins and auditors can also download the raw encrypted file
   to show it is unreadable.
7. **AI alerts and audit** (admin1): *AI alerts* shows `EARLY_RELEASE_PROBING` and
   `INTEGRITY_FAILURE` with plain-English reasons; *Restrict account* locks officer1 out at once.
   *How it works* shows the story as a live feed; *Audit log → Verify* checks every hash link and
   ML-DSA signature; *Anchor* puts the log's Merkle root on the blockchain.

The demo buttons and one-click sign-in exist only in demo mode (`EXAM_DEMO_MODE=1`, set by the start
scripts). Automatic page refreshes are logged but not scored by the AI.

### 14.4 Real blockchain

`./start.sh --real-chain` replaces the simulated chain with a Hardhat Ethereum node on the same
machine: papers are registered by real `ExamVault.sealPaper` transactions, custodian approvals are
real `approveRelease` transactions signed by five separate custodian accounts, audit batches are
anchored with `AuditAnchor.anchorBatch`, and HIGH AI alerts are recorded with `flagRisk`. The
security view and the environment bar show the network, block number and contract address.

A Hardhat node keeps its chain only while it runs. After a restart, use `--reset` (or seal new
papers): papers sealed earlier are not on the new chain and cannot be released (fail closed).

Manual alternative (5 terminals), and the freeze demo: `npx hardhat node`; `npx hardhat run
scripts/setup-local.js --network localhost`; `npx hardhat run gateway/server.js --network localhost`;
`EXAM_CHAIN=gateway python -m controlcenter serve --flag-on-chain` (from `control_center`);
`PAPER_ID=pap_... npx hardhat run scripts/custodian-approve.js --network localhost` or
`scripts/custodian-freeze.js` (dashboard shows `BLOCKED`).

### 14.5 AWS: EC2 server + S3 storage

**On the EC2 server** (Ubuntu 24.04, `t3.small` is enough):

```bash
sudo apt update && sudo apt install -y python3-venv nodejs npm tmux git
git clone https://github.com/adityarenushe21/exam-crypto-cloud.git && cd exam-crypto-cloud
./start.sh --real-chain --reset --bg
```

**From your laptop**, open an SSH tunnel and keep that window open (the server listens only on the
EC2 machine itself; nothing is exposed to the internet):

```bash
ssh -i examvault-key.pem -N -L 8000:127.0.0.1:8000 ubuntu@<EC2-public-IP>
```

Then open http://localhost:8000. The environment bar shows **AWS EC2 · instance type · region**,
read from the EC2 instance metadata service.

**S3 storage with an IAM role** (no access keys on the server):

1. **S3 → Create bucket**: a unique name such as `examvault-<yourname>-papers`, the same region as
   the EC2 instance, *Block all public access* ON, *Bucket Versioning* ON, default encryption
   *SSE-S3* (or SSE-KMS with a key you create).
2. **IAM → Roles → Create role**: trusted entity *AWS service → EC2*. Add an inline policy that
   allows only `s3:GetObject`, `s3:PutObject` on `arn:aws:s3:::<bucket>/*` and `s3:ListBucket` on
   `arn:aws:s3:::<bucket>` (plus `kms:Encrypt`, `kms:Decrypt`, `kms:GenerateDataKey` on the key if you
   use SSE-KMS). Name it `examvault-ec2-role`.
3. **EC2 → your instance → Actions → Security → Modify IAM role**: choose `examvault-ec2-role`.
4. On the server: `./start.sh --stop; ./start.sh --real-chain --s3 <bucket> --reset --bg`
   (add `--kms <key-arn>` for SSE-KMS).

The security view then shows `s3://<bucket>/papers/<id>/v1/ciphertext.bin` and the encryption that
**S3 itself reports** for the object (read back with `HeadObject`). Only ciphertext ever reaches S3;
AWS encryption is an extra layer. More detail and a least-privilege policy:
[core_crypto/docs/AWS_S3_SETUP.md](core_crypto/docs/AWS_S3_SETUP.md).

**Updating the server later:** `cd ~/exam-crypto-cloud && git pull && ./start.sh --stop && ./start.sh --real-chain --bg`.

### 14.6 Command-line tools (no browser)

```powershell
cd core_crypto
python -m examcrypto make-sample                    # creates output\sample_paper.pdf
python -m examcrypto seal output\sample_paper.pdf --exam-id CS301-ENDSEM --release-at 2026-12-01T09:00:00Z
python -m examcrypto verify <paper_id>
python -m examcrypto release <paper_id>             # refused before the release time
python -m examcrypto verify-events                  # check the signed audit chain
python scripts\benchmark.py --quick                 # timings on this PC

cd ..\ai_detection
python -m threatdetect evaluate                     # AI evaluation on synthetic data
python -m threatdetect demo

cd ..\control_center
python -m controlcenter create-user --username alice --role release_officer   # asks for a password
python -m controlcenter enable-mfa --username alice # prints a setup key for an authenticator app
python -m controlcenter list-users
```

### 14.7 Configuration

| Variable | Values | Default | Meaning |
|---|---|---|---|
| `EXAM_KEY_PASSPHRASE` | text | asked at start | Passphrase for the key files (avoid in shared terminals) |
| `EXAM_CHAIN` | `mock` / `gateway` | `mock` | Mock chain, or the chain gateway to a real chain |
| `EXAM_CHAIN_GATEWAY_URL` | URL | `http://127.0.0.1:8546` | Where the gateway runs |
| `EXAM_STORAGE` | `local` / `s3` | `local` | Where ciphertext and manifests are stored |
| `EXAM_S3_BUCKET`, `EXAM_S3_PREFIX`, `EXAM_S3_KMS_KEY_ID` | text | — | S3 settings (KMS key optional) |
| `CONTROLCENTER_DATA_DIR` | folder | `core_crypto` | Where `keys/` and `local_storage/` live |
| `EXAM_DEMO_MODE` | `1` | off | Demo-only routes: one-click sign-in, custodian and tampering buttons; **never in production** |
| `GATEWAY_DEV_CUSTODIANS` | `1` | off | Gateway: lets the demo play the custodians on a **local Hardhat chain only** |

`python -m controlcenter serve` options: `--port 8000`, `--no-watcher` (no AI thread),
`--flag-on-chain` (send HIGH alerts to the chain).

### 14.8 Manual start (without the scripts)

```bash
python3 -m venv .venv && source .venv/bin/activate          # Windows: .\.venv\Scripts\Activate.ps1
pip install -r core_crypto/requirements.txt -r ai_detection/requirements.txt
cd core_crypto && python -m examcrypto init-keys && cd ../control_center    # once: choose a passphrase (12+ characters)
python -m controlcenter demo-users                            # once: note the 4 passwords
EXAM_DEMO_MODE=1 python -m controlcenter serve                # PowerShell: $env:EXAM_DEMO_MODE = "1"
```

### 14.9 Troubleshooting

| Problem | Fix |
|---|---|
| `No module named examcrypto` / `controlcenter` | Run the command from the module's folder (`core_crypto`, `control_center`, `ai_detection`) with the venv active |
| Wrong passphrase / key error | Use the passphrase from `init-keys`; if it is lost, delete `core_crypto\keys` and run `init-keys` again (old papers can no longer be opened) |
| `wrong key passphrase` from `start.sh` | Type the passphrase you chose at `init-keys`; it is then saved for restarts |
| `CHAIN_UNAVAILABLE` (503) | The chain gateway is not running: restart with `--real-chain`, or without it for the simulated chain |
| A paper shows *Not on chain* | It was sealed before the Hardhat node restarted: use `--reset` or seal a new paper |
| `cannot use the S3 bucket` | IAM role attached to the instance? Bucket name and region right? See 14.5 |
| Port 8000 in use | `./start.sh --port 8010` (and tunnel 8010) |
| Browser shows nothing over SSH | The tunnel command must run on your **laptop**, not on the server, and stay open |

## 15. Honest status and limitations

| Verified | Where |
|---|---|
| examcrypto tests (105 at the time), 26 Hardhat tests, gateway, real local-chain seal + anchoring + correct refusals | Aditya's Windows PC (Python 3.14.7, Node 24) |
| All Python suites (111 + 31 + 33 at the time), the whole demo in a browser | AWS EC2 t3.small, Ubuntu 24.04, Python 3.12 (Aditya's deployment) |
| All current Python suites (121 + 31 + 35), gateway unit tests (12), ChronoSeal, 25-check browser walkthrough, `start.sh`, benchmark | a Linux test environment |
| `start.sh --real-chain` (Hardhat node + gateway with demo custodians) and `start.ps1` | written and unit-tested (gateway logic); **first full run pending on EC2 / Windows** |
| Real AWS S3 with the EC2 IAM role | **not yet**: tested against a fake S3 client only ([setup in 14.5](#145-aws-ec2-server--s3-storage)) |
| AI accuracy | **synthetic** data only ([evaluation](ai_detection/reports/evaluation.md)), not real-world accuracy |

Main limitations:
- Both key pairs live in one local folder (a real system would use an HSM or KMS).
- Release time comes from the server clock plus the chain's block time.
- One exam centre on-chain.
- Flask development server; HTTPS must be added in front for deployment (the demo is reached
  through an SSH tunnel, so nothing is exposed to the internet).
- Demo mode stores the key passphrase in `.examvault/passphrase` for convenience and offers
  one-click sign-in. Both are for demonstrations only.

## 16. Team

| Member | Responsible for | Folder |
|---|---|---|
| Aditya Renushe | Secure upload, post-quantum encryption and cloud storage | [`core_crypto/`](core_crypto/README.md) |
| Harsh Kapile | Blockchain integrity: smart contracts, chain gateway, ChronoSeal | [`blockchain/examvault/`](blockchain/examvault/README.md) |
| Ansh Sahni | AI threat detection | [`ai_detection/`](ai_detection/README.md) |
| Nayan D. Padghan | Alerting, access control and administrator dashboard | [`control_center/`](control_center/README.md) |

Guide: **Shital Kakad**.
