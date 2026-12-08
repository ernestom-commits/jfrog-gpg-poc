# JFrog GPG Signing Enforcement — PoC

Demonstrates how to enforce GPG artifact signing across a JFrog Artifactory repository using a three-layer architecture: two platform Workers and a CI pipeline.

Closes **NIST SP 800-218 Requirement 4.1.5.3** — *establish and follow procedures for ensuring software binary components are signed with an approved key.*

---

## Architecture

```mermaid
flowchart TD
    subgraph DEV["🧑‍💻 Developer"]
        A[Create artifact] --> B[gpg --detach-sign\nproduces artifact.asc]
        B --> C[Upload artifact.asc\nto Artifactory]
        C --> D[Upload artifact\nto Artifactory]
    end

    subgraph PLATFORM["⚙️ JFrog Platform — Workers"]
        E{"BEFORE_UPLOAD\ngpg-signature-gate\n.asc present?"}
        F[UPLOAD_PROCEED\nartifact lands in repo]
        G[UPLOAD_STOP\nHTTP 409 — blocked]
        H[AFTER_CREATE\ngpg-signature-verify\nstamps audit properties]
        I["gpg.signed=true\ngpg.verified_at\ngpg.method=presence-only\ngpg.signature_key"]
    end

    subgraph CI["🔁 CI Pipeline — GitHub Actions"]
        J[Download artifact + .asc\nfrom Artifactory]
        K[gpg --verify\nRSA/EdDSA check]
        L["✅ gpg.ci.verified=true\ntrusted_fpr stamped"]
        M["❌ gpg.ci.verified=false\npipeline fails · no promotion"]
    end

    D --> E
    E -->|yes| F
    E -->|no| G
    F --> H
    H --> I
    I --> J
    J --> K
    K -->|pass| L
    K -->|fail| M
```

### Why three layers?

The JFrog Worker sandbox blocks all external module loading — `npm:` specifiers, CDN imports, and `.mjs` bundles are rejected at runtime. Cryptographic libraries like `openpgp.js` cannot run on-platform. The layered design splits responsibilities:

| Layer | What it enforces | Where |
|-------|-----------------|-------|
| `gpg-signature-gate` | Signature must exist **before** artifact lands | Platform (BEFORE_UPLOAD) |
| `gpg-signature-verify` | Immutable audit trail per artifact | Platform (AFTER_CREATE) |
| `gpg-verify.yml` | Cryptographic RSA/EdDSA validity + trusted key | CI (GitHub Actions) |

---

## Repository layout

```
.github/workflows/
  deploy-workers.yml   # Deploy both workers to your JFrog instance
  gpg-verify.yml       # Sign → upload → verify demo (3 scenarios)

gpg-signature-gate/
  worker.ts            # BEFORE_UPLOAD: blocks artifact if .asc missing
  manifest.json        # Event binding, repo filter
  types.ts             # TypeScript types for BEFORE_UPLOAD

gpg-signature-verify/
  worker.ts            # AFTER_CREATE: stamps gpg.* audit properties
  manifest.json        # Event binding, repo filter
  types.ts             # TypeScript types for AFTER_CREATE
```

---

## Setup

### 1. Fork this repo

### 2. Set repository secrets

| Secret | Value |
|--------|-------|
| `JF_ACCESS_TOKEN` | JFrog access token with read/write on target repo + Workers admin |
| `GPG_SIGNING_KEY` | ASCII-armored private key: `gpg --armor --export-secret-keys <fingerprint>` |
| `GPG_PUBLIC_KEY` | ASCII-armored public key: `gpg --armor --export <fingerprint>` |

### 3. Set repository variables

| Variable | Example |
|----------|---------|
| `JF_URL` | `https://your-instance.jfrog.io` |
| `JF_REPO` | `your-generic-local` |

### 4. Update the repo filter in both manifests

Edit `filterCriteria.artifactFilterCriteria.repoKeys` in `gpg-signature-gate/manifest.json` and `gpg-signature-verify/manifest.json` to match your target repository key.

### 5. Deploy the workers

Actions → **Deploy JFrog Workers** → Run workflow → `both`

This calls `jf worker deploy` for each worker. Confirm both appear as enabled under **Platform → Workers** in your JFrog instance.

### 6. Run the demo

Actions → **GPG Signature — Sign, Upload, and Verify** → Run workflow

---

## Demo scenarios

| `sign_mode` | What happens | Expected result |
|-------------|-------------|-----------------|
| `valid` | Signs correctly, uploads `.asc` then artifact | Pipeline succeeds; `gpg.ci.verified=true` stamped |
| `tamper` | Signs, appends a line to artifact, uploads | `gpg --verify` fails; pipeline fails; `gpg.ci.verified=false` |
| `no_sig` | Skips `.asc` upload, tries to upload artifact | Gate returns HTTP 409; artifact never lands |

---

## Verifying the result

After a `valid` run, check properties on the artifact:

```bash
RUN_ID=<github-run-id>
jf rt curl -s -XGET \
  "/api/storage/${JF_REPO}/gpg-ci-demo/${RUN_ID}/demo-artifact-1.0.0.txt?properties" \
  | jq '.properties'
```

Expected properties:

```json
{
  "gpg.ci.verified":    ["true"],
  "gpg.ci.trusted_fpr": ["<key fingerprint>"],
  "gpg.ci.verified_at": ["2026-..."],
  "gpg.ci.workflow_run":["<run-id>"],
  "gpg.signed":         ["true"],
  "gpg.method":         ["presence-only"],
  "gpg.verified_at":    ["2026-..."]
}
```

Query all verified artifacts across the registry (Artifactory AQL):

```
items.find({
  "repo": "your-generic-local",
  "@gpg.ci.verified": "true"
}).include("name", "repo", "path", "properties")
```

---

## Known limitations

**Workers cannot perform cryptographic verification.** The JFrog Worker sandbox (Deno-based, server-side) blocks all external module loading. `gpg.method=presence-only` in the worker-stamped properties is an intentional signal — cryptographic validity is enforced by the CI pipeline (`gpg.ci.verified`).

**Gate is fail-open on unexpected platform errors.** If the HTTP call inside the gate returns something other than 200 or 404, the upload proceeds with `UPLOAD_WARN` to avoid blocking all uploads on a platform issue. The AFTER_CREATE worker still fires and stamps the artifact.

---

## GPG key used in this demo

```
Fingerprint: 3120AC1EF0E24A0C39EC423965868A7AE9BA3864
UID:         JFrog Demo Signing Key
```

Replace with your organization's key fingerprint for a real deployment.
