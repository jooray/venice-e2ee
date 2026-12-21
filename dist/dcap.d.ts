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
import type { DcapVerifier } from './types.js';
/**
 * Load @phala/dcap-qvl now and check that it authenticates CRLs.
 *
 * `createDcapVerifier()` loads the verifier lazily, on the first quote, so a
 * missing or outdated install would otherwise only show up as failed sessions.
 * Call this at startup to fail there instead.
 */
export declare function assertDcapVerifierAvailable(): Promise<void>;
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
export declare function createDcapVerifier(pccsUrl?: string): DcapVerifier;
export type { DcapVerifier, DcapVerifyResult } from './types.js';
//# sourceMappingURL=dcap.d.ts.map