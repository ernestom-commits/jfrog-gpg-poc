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
 * Worker 1: SPDX-1.x tag-value → CycloneDX SBOM converter
 * ---------------------------------------------------------
 * Event:   AFTER_CREATE
 * Trigger: *.spdx files (NOT *.spdx.json — that's SPDX 2.x)
 *
 * Filter to set in Workers UI:
 *   Repository pattern: demo-sbom-local
 *   Path pattern:       **\/*.spdx
 *
 * What it does:
 *   1. Downloads the .spdx file content
 *   2. Parses SPDX 1.x tag-value format
 *   3. Converts to CycloneDX 1.5 JSON
 *   4. Uploads result as <basename>.cdx.json in the same folder
 *      → triggers Worker 2 (SBOM Promoter)
 *
 * See spdxconvert.txt for the full annotated source.
 */

export default async (
  context: PlatformContext,
  data: AfterCreateRequest
): Promise<AfterCreateResponse> => {
  const { key: repoKey, path } = data.metadata.repoPath;

  try {
    if (!looksLikeSpdxTagValueFile(path)) {
      return { message: `Skipped ${repoKey}/${path}: not an SPDX tag-value file pattern` };
    }

    if (isAlreadyConverted(path)) {
      return { message: `Skipped ${repoKey}/${path}: already a CycloneDX output file` };
    }

    const downloadRes = await context.clients.platformHttp.get(
      `/artifactory/${repoKey}/${path}`
    );

    if (downloadRes.status !== 200) {
      return {
        message: `Could not download ${repoKey}/${path} (status ${downloadRes.status})`,
      };
    }

    const rawText: string =
      typeof downloadRes.data === 'string' ? downloadRes.data : JSON.stringify(downloadRes.data);

    if (!/^\s*SPDXVersion\s*:/m.test(rawText)) {
      return {
        message: `Skipped ${repoKey}/${path}: content does not contain an SPDXVersion tag`,
      };
    }

    const spdxDoc = parseSpdxTagValue(rawText);

    if (!spdxDoc.packages.length) {
      return { message: `Skipped ${repoKey}/${path}: no PackageName tags found` };
    }

    const cdxDoc = convertSpdxTagValueToCycloneDx(spdxDoc);

    const outputPath = toCycloneDxPath(path);

    const uploadRes = await context.clients.platformHttp.put(
      `/artifactory/${repoKey}/${outputPath}`,
      JSON.stringify(cdxDoc, null, 2),
      { 'Content-Type': 'application/json' }
    );

    if (uploadRes.status >= 200 && uploadRes.status < 300) {
      return {
        message: `Converted ${repoKey}/${path} -> ${repoKey}/${outputPath}`,
      };
    }

    return {
      message: `Conversion succeeded but deploy of ${outputPath} failed (status ${uploadRes.status})`,
    };
  } catch (error: any) {
    console.error(
      `SPDX1-tagvalue->CycloneDX worker failed for ${repoKey}/${path}: ${error.status || ''} ${error.message}`
    );
    return { message: `Error converting ${repoKey}/${path}: ${error.message}` };
  }
};

function looksLikeSpdxTagValueFile(path: string): boolean {
  return /\.spdx$/i.test(path) && !/\.spdx\.json$/i.test(path);
}

function isAlreadyConverted(path: string): boolean {
  return /\.cdx\.json$/i.test(path);
}

function toCycloneDxPath(path: string): string {
  if (/\.spdx$/i.test(path)) {
    return path.replace(/\.spdx$/i, '.cdx.json');
  }
  return `${path}.cdx.json`;
}

interface ParsedSpdxPackage {
  name: string;
  spdxId?: string;
  version?: string;
  supplier?: string;
  originator?: string;
  downloadLocation?: string;
  homepage?: string;
  licenseConcluded?: string;
  licenseDeclared?: string;
  copyrightText?: string;
  description?: string;
  checksums: { algorithm: string; checksumValue: string }[];
  externalRefs: { referenceCategory: string; referenceType: string; referenceLocator: string }[];
}

interface ParsedSpdxDoc {
  spdxVersion?: string;
  dataLicense?: string;
  documentName?: string;
  documentNamespace?: string;
  documentComment?: string;
  documentDescribes?: string;
  creators: string[];
  created?: string;
  relationships: { spdxElementId: string; relationshipType: string; relatedSpdxElement: string }[];
  packages: ParsedSpdxPackage[];
}

function parseSpdxTagValue(text: string): ParsedSpdxDoc {
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const doc: ParsedSpdxDoc = { creators: [], relationships: [], packages: [] };
  let currentPackage: ParsedSpdxPackage | null = null;
  let inTextBlock = false;
  let textBlockTag: string | null = null;
  let textBlockLines: string[] = [];

  const flushPackage = () => {
    if (currentPackage) doc.packages.push(currentPackage);
    currentPackage = null;
  };

  const assignTag = (tag: string, value: string) => {
    switch (tag) {
      case 'SPDXVersion': doc.spdxVersion = value; return;
      case 'DataLicense': doc.dataLicense = value; return;
      case 'DocumentName': doc.documentName = value; return;
      case 'DocumentNamespace': doc.documentNamespace = value; return;
      case 'DocumentComment': doc.documentComment = value; return;
      case 'DocumentDescribes': doc.documentDescribes = value; return;
      case 'Creator': doc.creators.push(value); return;
      case 'Created': doc.created = value; return;
      case 'Relationship': {
        const parts = value.split(/\s+/);
        if (parts.length >= 3) {
          doc.relationships.push({
            spdxElementId: parts[0],
            relationshipType: parts[1],
            relatedSpdxElement: parts[2],
          });
        }
        return;
      }
      case 'PackageName':
        flushPackage();
        currentPackage = { name: value, checksums: [], externalRefs: [] };
        return;
      default: break;
    }
    if (!currentPackage) return;
    switch (tag) {
      case 'PackageSPDXID': currentPackage.spdxId = value; break;
      case 'PackageVersion': currentPackage.version = value; break;
      case 'PackageSupplier': currentPackage.supplier = value; break;
      case 'PackageOriginator': currentPackage.originator = value; break;
      case 'PackageDownloadLocation': currentPackage.downloadLocation = value; break;
      case 'PackageHomePage': currentPackage.homepage = value; break;
      case 'PackageLicenseConcluded': currentPackage.licenseConcluded = value; break;
      case 'PackageLicenseDeclared': currentPackage.licenseDeclared = value; break;
      case 'PackageCopyrightText': currentPackage.copyrightText = value; break;
      case 'PackageDescription':
      case 'PackageSummary': currentPackage.description = value; break;
      case 'PackageChecksum': {
        const idx = value.indexOf(':');
        if (idx !== -1) {
          currentPackage.checksums.push({
            algorithm: value.slice(0, idx).trim(),
            checksumValue: value.slice(idx + 1).trim(),
          });
        }
        break;
      }
      case 'PackageExternalRef': {
        const parts = value.split(/\s+/);
        if (parts.length >= 3) {
          currentPackage.externalRefs.push({
            referenceCategory: parts[0],
            referenceType: parts[1],
            referenceLocator: parts.slice(2).join(' '),
          });
        }
        break;
      }
      default: break;
    }
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (inTextBlock) {
      if (line.endsWith('</text>')) {
        textBlockLines.push(line.slice(0, -('</text>'.length)));
        assignTag(textBlockTag!, textBlockLines.join('\n').trim());
        inTextBlock = false; textBlockTag = null; textBlockLines = [];
      } else {
        textBlockLines.push(rawLine);
      }
      continue;
    }
    if (line === '' || line.startsWith('#')) continue;
    const sepIdx = line.indexOf(':');
    if (sepIdx === -1) continue;
    const tag = line.slice(0, sepIdx).trim();
    const value = line.slice(sepIdx + 1).trim();
    if (value.startsWith('<text>')) {
      const remainder = value.slice('<text>'.length);
      if (remainder.endsWith('</text>')) {
        assignTag(tag, remainder.slice(0, -('</text>'.length)).trim());
      } else {
        inTextBlock = true; textBlockTag = tag; textBlockLines = [remainder];
      }
      continue;
    }
    assignTag(tag, value);
  }
  flushPackage();
  return doc;
}

function convertSpdxTagValueToCycloneDx(spdx: ParsedSpdxDoc): any {
  const rootId =
    spdx.documentDescribes ||
    spdx.relationships.find((r) => r.relationshipType === 'DESCRIBES')?.relatedSpdxElement;
  const rootPkg = spdx.packages.find((p) => p.spdxId === rootId) || spdx.packages[0];
  const components = spdx.packages.filter((p) => p !== rootPkg).map((p) => spdxPackageToCdxComponent(p));
  const dependencies = buildDependencies(spdx.relationships, spdx.packages, rootPkg?.spdxId);
  const tools = spdx.creators.filter((c) => c.startsWith('Tool:')).map((c) => {
    const toolStr = c.replace(/^Tool:\s*/, '');
    const [name, version] = toolStr.split(/-(?=[^-]*$)/);
    return version ? { name, version } : { name: toolStr };
  });
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${randomUuid()}`,
    version: 1,
    metadata: {
      timestamp: spdx.created || new Date().toISOString(),
      tools: tools.length ? tools : [{ vendor: 'custom', name: 'spdx1-tagvalue-to-cyclonedx-jfrog-worker', version: '1.0.0' }],
      ...(rootPkg ? { component: spdxPackageToCdxComponent(rootPkg, true) } : {}),
    },
    components,
    ...(dependencies.length ? { dependencies } : {}),
  };
}

function spdxPackageToCdxComponent(pkg: ParsedSpdxPackage, isRootComponent = false): any {
  const purl = pkg.externalRefs.find((r) => r.referenceType === 'purl')?.referenceLocator;
  const component: any = { type: 'library', 'bom-ref': pkg.spdxId || pkg.name, name: pkg.name };
  if (pkg.version) component.version = pkg.version;
  if (purl) component.purl = purl;
  if (pkg.description) component.description = pkg.description;
  if (pkg.homepage && pkg.homepage !== 'NOASSERTION') {
    component.externalReferences = [{ type: 'website', url: pkg.homepage }];
  }
  const expr = (pkg.licenseConcluded && pkg.licenseConcluded !== 'NOASSERTION' && pkg.licenseConcluded)
    || (pkg.licenseDeclared && pkg.licenseDeclared !== 'NOASSERTION' && pkg.licenseDeclared);
  if (expr) {
    component.licenses = /^[A-Za-z0-9.\-+]+$/.test(expr) ? [{ license: { id: expr } }] : [{ expression: expr }];
  }
  const HASH_MAP: Record<string, string> = { MD5: 'MD5', SHA1: 'SHA-1', SHA224: 'SHA-224', SHA256: 'SHA-256', SHA384: 'SHA-384', SHA512: 'SHA-512' };
  const hashes = pkg.checksums.map((c) => { const alg = HASH_MAP[c.algorithm]; return alg ? { alg, content: c.checksumValue } : null; }).filter(Boolean);
  if (hashes.length) component.hashes = hashes;
  if (pkg.copyrightText && pkg.copyrightText !== 'NOASSERTION') component.copyright = pkg.copyrightText;
  const supplierRaw = pkg.supplier;
  if (supplierRaw && supplierRaw !== 'NOASSERTION') {
    component.supplier = { name: supplierRaw.replace(/^(Organization|Person):\s*/i, '') };
  }
  return component;
}

function buildDependencies(relationships: ParsedSpdxDoc['relationships'], packages: ParsedSpdxPackage[], rootSpdxId?: string): any[] {
  const validIds = new Set(packages.map((p) => p.spdxId).filter(Boolean) as string[]);
  const byRef = new Map<string, Set<string>>();
  for (const rel of relationships) {
    if (rel.relationshipType !== 'DEPENDS_ON') continue;
    if (!validIds.has(rel.spdxElementId) || !validIds.has(rel.relatedSpdxElement)) continue;
    if (!byRef.has(rel.spdxElementId)) byRef.set(rel.spdxElementId, new Set());
    byRef.get(rel.spdxElementId)!.add(rel.relatedSpdxElement);
  }
  const dependencies: any[] = [];
  for (const [ref, deps] of byRef.entries()) {
    dependencies.push({ ref, dependsOn: Array.from(deps) });
  }
  if (rootSpdxId && !byRef.has(rootSpdxId)) dependencies.unshift({ ref: rootSpdxId, dependsOn: [] });
  return dependencies;
}

function randomUuid(): string {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === 'x' ? r : (r & 0x3) | 0x8).toString(16);
  });
}
