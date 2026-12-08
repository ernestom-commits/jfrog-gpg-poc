/**
 * DISCLAIMER — LAB AND DEMO USE ONLY
 * ------------------------------------
 * This file is provided as an example and template for educational, lab, and
 * demonstration environments. It is NOT intended for production use.
 *
 * - No warranty of any kind is provided, express or implied.
 * - There is no assurance of fitness for a particular purpose, correctness,
 *   security, or reliability.
 * - This code is offered as-is with no commitment to maintenance, support,
 *   bug fixes, or future compatibility.
 *
 * Before deploying in any production or customer-facing environment, this
 * code MUST be reviewed, hardened, and adapted to your specific requirements
 * by qualified engineering staff.
 * ------------------------------------
 */
/**
 * Worker 2: SBOM Promoter — CycloneDX → AppTrust version + lifecycle promotion
 * ------------------------------------------------------------------------------
 * Event:   AFTER_CREATE
 * Trigger: *.cdx.json files (produced by Worker 1, or uploaded directly)
 *
 * What it does:
 *   1. Reads the CycloneDX SBOM and extracts component PURLs
 *   2. Calls Xray component summary for each component (using JFrog native IDs)
 *   3. If any component has CVSS ≥ 9.0 or a blocked license → stamps BLOCKED
 *   4. If clean → stamps APPROVED and creates an AppTrust version
 *
 * IMPORTANT: AfterCreate is notification-only — this worker cannot block
 * the upload. It fires after the file is already stored.
 *
 * Key fix: Xray component summary API requires JFrog native component IDs
 * (gav://, npm://) — PURLs (pkg:maven/...) are rejected with HTTP 400.
 * Worker-created files do NOT re-trigger AFTER_CREATE on other workers
 * (anti-loop protection), so .cdx.json must be uploaded directly to trigger this.
 */

// CVE CVSS threshold and blocked license IDs for the policy gate.
const BLOCK_CVSS  = 9.0;
const BLOCK_LICENSES = new Set(["GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0", "AGPL-3.0-only", "SSPL-1.0"]);

interface PolicyViolation {
  component: string;
  cve?: string;
  cvss?: number;
  license?: string;
}

function purlToComponentId(purl: string): string {
  const maven = purl.match(/^pkg:maven\/([^/]+)\/([^@]+)@(.+)$/);
  if (maven) return `gav://${maven[1]}:${maven[2]}:${maven[3]}`;
  const npm = purl.match(/^pkg:npm\/((?:@[^/]+\/)?.+?)@(.+)$/);
  if (npm) return `npm://${npm[1]}:${npm[2]}`;
  const pypi = purl.match(/^pkg:pypi\/([^@]+)@(.+)$/);
  if (pypi) return `pypi://${pypi[1]}:${pypi[2]}`;
  const cargo = purl.match(/^pkg:cargo\/([^@]+)@(.+)$/);
  if (cargo) return `cargo://${cargo[1]}:${cargo[2]}`;
  return purl; // fallback: pass as-is
}

async function checkPolicy(
  context: PlatformContext,
  cdxJson: any
): Promise<PolicyViolation[]> {
  const purls: string[] = (cdxJson.components ?? [])
    .map((c: any) => c.purl)
    .filter(Boolean);

  if (purls.length === 0) return [];

  const componentIds = purls.map(purlToComponentId);
  const res = await context.clients.platformHttp.post(
    "/xray/api/v1/summary/component",
    { component_details: componentIds.map((id: string) => ({ component_id: id })) }
  );

  const violations: PolicyViolation[] = [];
  for (const comp of res.data?.artifacts ?? []) {
    const id = comp.general?.component_id ?? comp.general?.name ?? "?";

    for (const issue of comp.issues ?? []) {
      for (const cve of issue.cves ?? []) {
        const score = parseFloat(cve.cvss_v2?.split("/")[0] ?? "0");
        if (score >= BLOCK_CVSS) {
          violations.push({ component: id, cve: cve.cve, cvss: score });
        }
      }
    }

    for (const lic of comp.licenses ?? []) {
      if (BLOCK_LICENSES.has(lic.name)) {
        violations.push({ component: id, license: lic.name });
      }
    }
  }

  return violations;
}

async function stampProperties(
  context: PlatformContext,
  repoKey: string,
  path: string,
  props: Record<string, string>
): Promise<void> {
  const qs = Object.entries(props).map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join(";");
  await context.clients.platformHttp.put(
    `/artifactory/api/storage/${repoKey}/${path}?properties=${qs}`
  );
}

export default async (
  context: PlatformContext,
  data: AfterCreateRequest
): Promise<AfterCreateResponse> => {
  let message = "OK";

  try {
    if (!data.metadata.repoPath.path.endsWith(".cdx.json")) {
      message = `Skipping: not a CycloneDX file (${data.metadata.repoPath.path})`;
      return { message };
    }

    const { key: repoKey, path } = data.metadata.repoPath;
    const application_key = "office";
    const version_name = (path.split('/').pop() || path).replace(/\.cdx\.json$/i, '');

    // Download and parse CycloneDX
    const dlRes = await context.clients.platformHttp.get(`/artifactory/${repoKey}/${path}`);
    const cdxJson = typeof dlRes.data === "string" ? JSON.parse(dlRes.data) : dlRes.data;

    // Policy gate: CVE (CVSS ≥ 9.0) and license check
    const violations = await checkPolicy(context, cdxJson);

    if (violations.length > 0) {
      const summary = violations.map(v =>
        v.cve ? `${v.component} → ${v.cve} CVSS ${v.cvss}` : `${v.component} → license ${v.license}`
      ).join(" | ");

      await stampProperties(context, repoKey, path, {
        "sbom.policy.status":     "BLOCKED",
        "sbom.policy.violations": String(violations.length),
        "sbom.policy.summary":    summary.slice(0, 500),
      });

      message = `BLOCKED: ${violations.length} policy violation(s) — ${summary}`;
      console.warn(message);
      return { message };
    }

    // Clean — stamp APPROVED and create AppTrust version
    await stampProperties(context, repoKey, path, {
      "sbom.policy.status":     "APPROVED",
      "sbom.policy.violations": "0",
    });

    let apptrustMsg: string;
    try {
      const res1 = await context.clients.platformHttp.post(
        `/apptrust/api/v1/applications/${application_key}/versions`,
        {
          "version": version_name,
          "sources": { "artifacts": [{ "path": `${repoKey}/${path}` }] }
        }
      );
      console.log(`Create Version Result: ${res1.status}`);
      apptrustMsg = `Created AppTrust version '${version_name}'`;
    } catch (appErr: any) {
      if (appErr.status === 409) {
        apptrustMsg = `AppTrust version '${version_name}' already exists (idempotent)`;
        console.log(apptrustMsg);
      } else {
        throw appErr;
      }
    }
    message = `APPROVED: ${apptrustMsg} for '${application_key}'.`;
  } catch (error: any) {
    message = `SBOM Promotion failed with status ${error.status || "<none>"}: ${error.message}`;
    console.error(message);
  }

  return { message };
};
