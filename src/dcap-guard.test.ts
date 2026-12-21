/**
 * createDcapVerifier must refuse a verifier that cannot authenticate CRLs, and
 * must not turn a verifier's silence into a pass.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';

afterEach(() => {
  vi.doUnmock('@phala/dcap-qvl');
  vi.resetModules();
});

async function verifierWith(mod: Record<string, unknown>) {
  vi.doMock('@phala/dcap-qvl', () => mod);
  const { createDcapVerifier } = await import('./dcap.js');
  return createDcapVerifier('https://pccs.test.invalid');
}

describe('assertDcapVerifierAvailable', () => {
  it('rejects a dcap-qvl that does not authenticate CRLs', async () => {
    vi.doMock('@phala/dcap-qvl', () => ({ PHALA_PCCS_URL: 'x', getCollateralAndVerify: vi.fn(), utils: {} }));
    const { assertDcapVerifierAvailable } = await import('./dcap.js');
    await expect(assertDcapVerifierAvailable()).rejects.toThrow(/does not authenticate CRLs/);
  });

  it('accepts the installed verifier', async () => {
    const { assertDcapVerifierAvailable } = await import('./dcap.js');
    await expect(assertDcapVerifierAvailable()).resolves.toBeUndefined();
  });
});

describe('createDcapVerifier guards', () => {
  it('refuses a dcap-qvl that does not authenticate CRLs, before fetching anything', async () => {
    const getCollateralAndVerify = vi.fn(async () => ({ status: 'UpToDate', advisory_ids: [] }));
    // The shape of @phala/dcap-qvl 0.3.9: utils without validateCollateralCrls.
    const verify = await verifierWith({ PHALA_PCCS_URL: 'x', getCollateralAndVerify, utils: {} });
    await expect(verify(new Uint8Array(8))).rejects.toThrow(/does not authenticate CRLs/);
    expect(getCollateralAndVerify).not.toHaveBeenCalled();
  });

  it.each([[undefined], [null], [{}], [{ status: '' }], [{ status: 7 }]])(
    'treats a verifier result without a status (%o) as a failure',
    async (result) => {
      const verify = await verifierWith({
        PHALA_PCCS_URL: 'x',
        getCollateralAndVerify: async () => result,
        utils: { validateCollateralCrls: () => [] },
      });
      await expect(verify(new Uint8Array(8))).rejects.toThrow(/no TCB status/);
    }
  );

  it('passes a named status through', async () => {
    const verify = await verifierWith({
      PHALA_PCCS_URL: 'x',
      getCollateralAndVerify: async () => ({ status: 'OutOfDate', advisory_ids: ['INTEL-SA-1'] }),
      utils: { validateCollateralCrls: () => [] },
    });
    await expect(verify(new Uint8Array(8))).resolves.toEqual({ status: 'OutOfDate', advisoryIds: ['INTEL-SA-1'] });
  });
});
