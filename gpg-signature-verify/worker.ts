/**
 * Worker: GPG Signature Verifier — AFTER_CREATE
 * ─────────────────────────────────────────────────────────────────────────────
 * Event:   AFTER_CREATE
 * Trigger: any artifact that is NOT a .asc file
 *
 * What it does:
 *   After an artifact lands, confirms the corresponding .asc signature file is
 *   present (guaranteed by the gpg-signature-gate BEFORE_UPLOAD worker), then
 *   stamps audit properties on the artifact.
 *
 *   Properties stamped:
 *     gpg.signed        = "true" | "false"
 *     gpg.signature_key = last 16 chars of .asc content (presence fingerprint)
 *     gpg.verified_at   = ISO timestamp
 *     gpg.method        = "presence-only"
 *     gpg.reason        = reason if .asc is missing
 *
 * Sandbox limitation (confirmed 2026-12-07):
 *   The JFrog Worker sandbox blocks all external module loading:
 *     - npm: specifiers are not resolved
 *     - dynamic import() of external URLs is blocked
 *     - Inline .mjs bundling is not sent to the server (TS-only bundling)
 *   Therefore openpgp.js CANNOT run in this sandbox in any deployment model
 *   (SaaS or self-hosted). Cryptographic RSA/EdDSA verification runs in the
 *   CI pipeline (gpg-verify.yml) which calls `gpg --verify` on the host.
 *
 * Requirement 4.1.5.3 closure:
 *   This worker + gpg-signature-gate enforce criteria (a) and (b):
 *     (a) signature must exist before artifact lands (gate, BEFORE_UPLOAD)
 *     (b) audit trail stamped on every signed artifact (this worker, AFTER_CREATE)
 *   Criteria (c) and (d) — cryptographic validity and trusted key — are covered
 *   by the CI pipeline (gpg-verify.yml, stamps gpg.ci.verified).
 */

import { PlatformContext } from 'jfrog-workers';
import { AfterCreateRequest, AfterCreateResponse } from './types';

export default async (
  context: PlatformContext,
  data: AfterCreateRequest,
): Promise<AfterCreateResponse> => {
  const { key: repoKey, path: artifactPath } = data.metadata.repoPath;

  if (artifactPath.endsWith('.asc')) {
    return { message: 'GPG verify: .asc landed; artifact annotation will fire on the artifact.' };
  }

  // ── fetch .asc ─────────────────────────────────────────────────────────────
  let ascContent = '';
  try {
    const ascRes = await context.clients.platformHttp.get(
      `/artifactory/${repoKey}/${artifactPath}.asc`,
    );
    ascContent = typeof ascRes.data === 'string' ? ascRes.data : '';
  } catch (err: any) {
    if (err?.status === 404) {
      await stampProps(context, repoKey, artifactPath, {
        'gpg.signed':      'false',
        'gpg.reason':      'signature_file_missing_post_upload',
        'gpg.verified_at': new Date().toISOString(),
        'gpg.method':      'presence-only',
      });
      return { message: `GPG verify: WARNING — .asc missing for ${artifactPath} (gate may have been bypassed).` };
    }
    return { message: `GPG verify: error fetching .asc — ${err?.status ?? err?.message}. Skipping annotation.` };
  }

  // Extract last 16 hex chars from the armored signature for quick identification.
  const sigLines   = ascContent.split('\n').filter(l => l && !l.startsWith('-----') && !l.startsWith('Hash:'));
  const sigSnippet = sigLines.length > 0 ? sigLines[sigLines.length - 1].slice(-16) : 'unknown';

  await stampProps(context, repoKey, artifactPath, {
    'gpg.signed':        'true',
    'gpg.signature_key': sigSnippet,
    'gpg.verified_at':   new Date().toISOString(),
    'gpg.method':        'presence-only',
  });

  return { message: `GPG verify: .asc confirmed for ${artifactPath}; audit properties stamped.` };
};

async function stampProps(
  context: PlatformContext,
  repoKey: string,
  path: string,
  props: Record<string, string>,
): Promise<void> {
  const qs = Object.entries(props)
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join(';');
  await context.clients.platformHttp.put(
    `/artifactory/api/storage/${repoKey}/${path}?properties=${qs}`,
  );
}
