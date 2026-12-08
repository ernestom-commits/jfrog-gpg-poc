/**
 * Worker: GPG Signature Gate — BEFORE_UPLOAD
 * ─────────────────────────────────────────────────────────────────────────────
 * Event:   BEFORE_UPLOAD
 * Trigger: any artifact that is NOT a .asc file
 *
 * What it does:
 *   Blocks an artifact upload with UPLOAD_STOP if the detached GPG signature
 *   file (<artifact-path>.asc) does not already exist in the same repository.
 *
 *   Upload order required by this gate:
 *     1. developer uploads artifact.jar.asc  (signature — always allowed through)
 *     2. developer uploads artifact.jar      (artifact — allowed only if .asc found)
 *
 *   Audit trail stamping is handled by gpg-signature-verify (AFTER_CREATE).
 *   Full cryptographic verification (gpg --verify) runs in the CI pipeline (gpg-verify.yml).
 *
 * Requirement 4.1.5.3 closure:
 *   This worker + gpg-signature-verify + CI pipeline together enforce:
 *     (a) signature must exist before artifact lands (this worker, BEFORE_UPLOAD)
 *     (b) audit trail stamped on every signed artifact (verifier, AFTER_CREATE)
 *     (c) RSA/EdDSA cryptographic validity enforced (CI pipeline, gpg --verify)
 */

import { PlatformContext } from 'jfrog-workers';
import { BeforeUploadRequest, BeforeUploadResponse, UploadStatus } from './types';

export default async (
  context: PlatformContext,
  data: BeforeUploadRequest,
): Promise<BeforeUploadResponse> => {
  const repoPath = data.metadata.repoPath!;
  const { key: repoKey, path } = repoPath;

  // Let .asc files through unconditionally — they are the signatures.
  if (path.endsWith(".asc")) {
    return {
      status: UploadStatus.UPLOAD_PROCEED,
      message: "GPG gate: .asc file allowed through.",
      modifiedRepoPath: repoPath,
    };
  }

  const ascPath = `/artifactory/${repoKey}/${path}.asc`;

  try {
    const res = await context.clients.platformHttp.get(ascPath);

    if (res.status === 200) {
      console.log(`GPG gate: .asc found for ${path} — allowing upload.`);
      return {
        status: UploadStatus.UPLOAD_PROCEED,
        message: "GPG gate: signature found, upload allowed.",
        modifiedRepoPath: repoPath,
      };
    }

    // .asc not present (handle any non-200 defensively)
    const msg =
      `BLOCKED: GPG signature missing. ` +
      `Upload ${path}.asc before uploading ${path}.`;
    console.warn(msg);
    return {
      status: UploadStatus.UPLOAD_STOP,
      message: msg,
      modifiedRepoPath: repoPath,
    };

  } catch (err: any) {
    if (err?.status === 404) {
      const msg =
        `BLOCKED: GPG signature missing. ` +
        `Upload ${path}.asc before uploading ${path}.`;
      console.warn(msg);
      return {
        status: UploadStatus.UPLOAD_STOP,
        message: msg,
        modifiedRepoPath: repoPath,
      };
    }

    // On unexpected error, fail open so a platform issue doesn't lock all uploads.
    const msg = `GPG gate: unexpected error checking for .asc (${err?.status ?? err?.message}). Allowing upload (fail-open).`;
    console.error(msg);
    return {
      status: UploadStatus.UPLOAD_WARN,
      message: msg,
      modifiedRepoPath: repoPath,
    };
  }
};
