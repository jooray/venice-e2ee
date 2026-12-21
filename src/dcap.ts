/**
 * Full TDX DCAP quote verification using @phala/dcap-qvl.
 *
 * This module wraps @phala/dcap-qvl to provide a DcapVerifier function
 * that can be passed to createVeniceE2EE({ dcapVerifier }).
 *
 * @phala/dcap-qvl is an optional peer dependency — install it separately:
 *   npm install @phala/dcap-qvl
 *
 * Usage:
 *   import { createDcapVerifier } from 'venice-e2ee/dcap';
 *   const e2ee = createVeniceE2EE({ apiKey, dcapVerifier: createDcapVerifier() });
 */
import type { DcapVerifier, DcapVerifyResult } from './types.js';

interface PhalaDcapModule {
  PHALA_PCCS_URL: string;
  getCollateralAndVerify(
    quoteBytes: Uint8Array,
    pccsUrl: string
  ): Promise<{ status: unknown; advisory_ids?: unknown[] }>;
  utils?: { validateCollateralCrls?: unknown };
}

/**
 * Refuse a verifier that does not authenticate CRLs.
 *
 * Before 0.5.3, @phala/dcap-qvl read the revoked serials out of whatever CRL it
 * was handed without checking who signed it (GHSA-2cjj-h43h-m6xj), so whoever
 * served the collateral decided whether a revoked PCK certificate passed. The
 * peer range already asks for a fixed version; this catches an install that
 * resolved an older one anyway, and fails instead of verifying less.
 */
function assertAuthenticatesCrls(phala: PhalaDcapModule): void {
  if (typeof phala.utils?.validateCollateralCrls !== 'function') {
    throw new Error(
      'The installed @phala/dcap-qvl does not authenticate CRLs; DCAP verification refuses to run. ' +
        'Install @phala/dcap-qvl@^0.7.5.'
    );
  }
}

// Keep the package name indirect so TypeScript and browser bundlers do not
// require an optional peer dependency unless the verifier is actually used.
async function loadPhala(): Promise<PhalaDcapModule> {
  const packageName = '@phala/dcap-qvl';
  try {
    return await import(packageName) as PhalaDcapModule;
  } catch {
    throw new Error(
      '@phala/dcap-qvl is required for DCAP verification. Install it: npm install @phala/dcap-qvl'
    );
  }
}

/**
 * Load @phala/dcap-qvl now and check that it authenticates CRLs.
 *
 * `createDcapVerifier()` loads the verifier lazily, on the first quote, so a
 * missing or outdated install would otherwise only show up as failed sessions.
 * Call this at startup to fail there instead.
 */
export async function assertDcapVerifierAvailable(): Promise<void> {
  assertAuthenticatesCrls(await loadPhala());
}

/**
 * Create a DCAP verifier backed by @phala/dcap-qvl.
 *
 * Performs full Intel TDX DCAP verification:
 * - PCK certificate chain validation up to Intel SGX Root CA
 * - Quote signature verification (ECDSA P-256)
 * - QE identity validation
 * - TCB level evaluation
 * - CRL checking: each CRL's signature, issuer chain and validity window are
 *   verified, and a CRL that cannot be parsed fails the quote
 *
 * Every failure to fetch or verify collateral throws, so a caller treats it as
 * a failed attestation. Requires @phala/dcap-qvl 0.7.5 or later.
 *
 * @param pccsUrl - PCCS server URL for collateral fetching. Default: Phala PCCS (https://pccs.phala.network)
 */
export function createDcapVerifier(pccsUrl?: string): DcapVerifier {
  return async (quoteBytes: Uint8Array): Promise<DcapVerifyResult> => {
    const phala = await loadPhala();
    assertAuthenticatesCrls(phala);
    const url = pccsUrl ?? phala.PHALA_PCCS_URL;
    const result = await phala.getCollateralAndVerify(quoteBytes, url);

    // A verifier that returns instead of throwing must still name a status;
    // anything else is treated as a failure, never as "no objection".
    if (!result || typeof result.status !== 'string' || result.status === '') {
      throw new Error('DCAP verifier returned no TCB status');
    }

    return {
      status: result.status,
      advisoryIds: Array.isArray(result.advisory_ids)
        ? result.advisory_ids.map(String)
        : [],
    };
  };
}

export type { DcapVerifier, DcapVerifyResult } from './types.js';
