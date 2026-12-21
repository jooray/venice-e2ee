/**
 * DCAP collateral must be authenticated, not merely parsed.
 *
 * The quote and its collateral come from Phala's dcap-qvl repository
 * (`sample/tdx_quote`, `sample/tdx_quote_collateral.json`): a real TDX quote and
 * the Intel-signed collateral for it. See `fixtures/dcap/README.md`.
 *
 * `createDcapVerifier` fetches collateral from a PCCS. Here that PCCS is a fake
 * served by a stubbed `fetch`, so every test can hand the verifier exactly the
 * collateral a hostile or compromised PCCS would. No test reaches the network:
 * the stub throws on any URL it does not serve.
 */
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import crypto from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { AsnParser, AsnSerializer, OctetString } from '@peculiar/asn1-schema';
import * as x509 from '@peculiar/asn1-x509';
import { createDcapVerifier } from './dcap.js';
import { verifyAttestation, type AttestationResponse } from './attestation.js';

const require = createRequire(import.meta.url);

const FIXTURES = new URL('./fixtures/dcap/', import.meta.url);
const QUOTE = new Uint8Array(readFileSync(new URL('tdx_quote', FIXTURES)));
const COLLATERAL: Record<string, string> = JSON.parse(
  readFileSync(new URL('tdx_quote_collateral.json', FIXTURES), 'utf8')
);

/** Inside every certificate, CRL, TCB Info and QE Identity window of the fixture. */
const NOW_SECS = 1751000000; // 2025-06-27T03:06:40Z
/** One second after the fixture's PCK CRL `nextUpdate`. */
const PCK_CRL_EXPIRED_SECS = 1752919236;

const PCCS = 'https://pccs.test.invalid';

// Two CRLs signed by a key that is not Intel's, taken from dcap-qvl's own
// tests (`dcap-qvl-js/tests/authenticated-crl.test.js`). The first revokes
// nothing, which is what an attacker serves to hide a revocation. The second
// lists the fixture's real PCK serial.
const ATTACKER_EMPTY_PCK_CRL_HEX =
  '3081b93062020101300a06082a8648ce3d04030230223120301e06035504030c175046322041747461636b65722043524c20497373756572170d3235303632363030303030305a170d3235303732363030303030305aa00f300d300b0603551d14040402021000300a06082a8648ce3d040302034700304402204d4fcf9d42f6090bbf64f705f01b5c22caab765a37262006c997c179e47cd72c02205fc43408e1ae5e670502f47d0b49a8cd4d9d85a10c40e40b065dc96096d031ef';
const ATTACKER_REVOKING_PCK_CRL_HEX =
  '3081e530818b020101300a06082a8648ce3d04030230223120301e06035504030c175046322041747461636b65722043524c20497373756572170d3235303632363030303030305a170d3235303732363030303030305a3027302502143c16ed54eacbb4ced072be72630c85788cf46e36170d3235303632363030303030305aa00f300d300b0603551d14040402021001300a06082a8648ce3d0403020349003046022100a5d942878f70ea8a063859b4d08077c86acad770c8fd9272749ae1c4839e50ac02210092f3bd828f4300c55da3d763ad07caa04a93abd5ba51d5d6d63447d951066487';

// ── The fake PCCS ─────────────────────────────────────────────────────

type Collateral = Record<string, string>;

/** What the fake PCCS serves for the test currently running. */
let served: Collateral = { ...COLLATERAL };
const requested: string[] = [];

function flipLastByte(hex: string): string {
  const bytes = Buffer.from(hex, 'hex');
  bytes[bytes.length - 1] ^= 0x01;
  return bytes.toString('hex');
}

function respond(body: BodyInit, headers: Record<string, string> = {}): Response {
  return new Response(body, { status: 200, headers });
}

/**
 * Answer the four PCCS endpoints dcap-qvl asks for, from `served`. Anything
 * else is a test bug or a real network call, and both should fail loudly.
 */
async function fakePccs(input: RequestInfo | URL): Promise<Response> {
  const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
  requested.push(url.href);
  if (url.origin !== PCCS) {
    throw new Error(`test attempted a network call to ${url.href}`);
  }
  const path = url.pathname;
  if (path === '/sgx/certification/v4/pckcrl') {
    return respond(Buffer.from(served.pck_crl, 'hex'), {
      'SGX-PCK-CRL-Issuer-Chain': encodeURIComponent(served.pck_crl_issuer_chain),
    });
  }
  if (path === '/tdx/certification/v4/tcb') {
    return respond(`{"tcbInfo":${served.tcb_info},"signature":"${served.tcb_info_signature}"}`, {
      'TCB-Info-Issuer-Chain': encodeURIComponent(served.tcb_info_issuer_chain),
    });
  }
  if (path === '/tdx/certification/v4/qe/identity') {
    return respond(`{"enclaveIdentity":${served.qe_identity},"signature":"${served.qe_identity_signature}"}`, {
      'SGX-Enclave-Identity-Issuer-Chain': encodeURIComponent(served.qe_identity_issuer_chain),
    });
  }
  if (path === '/sgx/certification/v4/rootcacrl') {
    // A PCCS serves the root CA CRL hex-encoded.
    return respond(served.root_ca_crl);
  }
  throw new Error(`fake PCCS has no endpoint ${url.href}`);
}

// Installed before the verifier module is first loaded, because some dcap-qvl
// versions capture `globalThis.fetch` at load time.
beforeAll(() => {
  vi.stubGlobal('fetch', vi.fn(fakePccs));
});
afterAll(() => {
  vi.unstubAllGlobals();
});

beforeEach(() => {
  served = { ...COLLATERAL };
  requested.length = 0;
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(NOW_SECS * 1000);
});
afterEach(() => {
  vi.useRealTimers();
});

const verify = () => createDcapVerifier(PCCS)(QUOTE);

// ── Through createDcapVerifier, as the proxy calls it ─────────────────

describe('createDcapVerifier with collateral from a PCCS', () => {
  it('accepts a genuine quote with Intel-signed, current collateral', async () => {
    const result = await verify();
    expect(result.status).toBe('UpToDate');
    expect(requested.every((u) => u.startsWith(PCCS))).toBe(true);
  });

  it('rejects a PCK CRL signed by a key that is not Intel\'s, even one that revokes nothing', async () => {
    // The attack the old verifier allowed: a PCCS (or anyone between it and
    // us) replaces Intel's CRL with an empty one, and a revoked PCK passes.
    served.pck_crl = ATTACKER_EMPTY_PCK_CRL_HEX;
    await expect(verify()).rejects.toThrow(/CRL/);
  });

  it('rejects an attacker-signed PCK CRL for its signature, not for what it lists', async () => {
    served.pck_crl = ATTACKER_REVOKING_PCK_CRL_HEX;
    await expect(verify()).rejects.toThrow(/CRL issuer does not match|CRL signature is invalid/);
  });

  it('rejects a PCK CRL whose signature was tampered with', async () => {
    served.pck_crl = flipLastByte(served.pck_crl);
    await expect(verify()).rejects.toThrow(/CRL signature is invalid/);
  });

  it('rejects a root CA CRL whose signature was tampered with', async () => {
    served.root_ca_crl = flipLastByte(served.root_ca_crl);
    await expect(verify()).rejects.toThrow(/CRL signature is invalid/);
  });

  it('rejects a CRL it cannot parse instead of skipping it', async () => {
    served.pck_crl = '00010203deadbeef';
    await expect(verify()).rejects.toThrow(/CRL/);
  });

  it('rejects a PCK CRL issuer chain that is not the PCK CRL issuer', async () => {
    // A genuine Intel chain, but for the TCB signing key, not the PCK CA.
    served.pck_crl_issuer_chain = served.tcb_info_issuer_chain;
    await expect(verify()).rejects.toThrow(/CRL/);
  });

  it('rejects an expired PCK CRL, so an old CRL cannot be replayed', async () => {
    vi.setSystemTime(PCK_CRL_EXPIRED_SECS * 1000);
    await expect(verify()).rejects.toThrow(/expired/i);
  });

  it('rejects when the PCCS fails, rather than verifying without collateral', async () => {
    vi.mocked(fetch).mockImplementationOnce(async () => new Response('down', { status: 503 }));
    await expect(verify()).rejects.toThrow();
  });
});

// ── A revoked PCK certificate ────────────────────────────────────────
//
// No Intel-signed CRL revokes the fixture's PCK, and none can be made. So this
// builds a small PKI of its own, with a root that stands in for Intel's, and
// hands the verifier the real quote under that root. dcap-qvl checks the PCK
// chain against the CRLs before it checks the quote's signatures, so the
// revocation decides the outcome; the control case shows the quote otherwise
// gets past the chain and fails later, on Intel's signature.

const ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';

function name(cn: string): x509.Name {
  return new x509.Name([
    new x509.RelativeDistinguishedName([
      new x509.AttributeTypeAndValue({ type: '2.5.4.3', value: new x509.AttributeValue({ printableString: cn }) }),
    ]),
  ]);
}

function ext(id: string, critical: boolean, value: object): x509.Extension {
  return new x509.Extension({ extnID: id, critical, extnValue: new OctetString(AsnSerializer.serialize(value)) });
}

const ab = (bytes: Uint8Array | number[]): ArrayBuffer => new Uint8Array(bytes).buffer;
const signDer = (key: crypto.KeyObject, data: ArrayBuffer) =>
  crypto.sign('sha256', Buffer.from(data), { key, dsaEncoding: 'der' });

interface Party {
  cn: string;
  key: crypto.KeyObject;
  pub: crypto.KeyObject;
  cert?: Buffer;
}

function party(cn: string): Party {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return { cn, key: privateKey, pub: publicKey };
}

const NOT_BEFORE = new Date((NOW_SECS - 86400 * 30) * 1000);
const NOT_AFTER = new Date((NOW_SECS + 86400 * 365) * 1000);

function issue(subject: Party, issuer: Party, serial: number[], ca: boolean): Buffer {
  const extensions = new x509.Extensions([ext(x509.id_ce_basicConstraints, true, new x509.BasicConstraints({ cA: ca }))]);
  if (ca) {
    const usage = x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign;
    extensions.push(ext(x509.id_ce_keyUsage, true, new x509.KeyUsage(usage)));
  }
  const tbs = new x509.TBSCertificate({
    version: x509.Version.v3,
    serialNumber: ab(serial),
    signature: new x509.AlgorithmIdentifier({ algorithm: ECDSA_WITH_SHA256 }),
    issuer: name(issuer.cn),
    validity: new x509.Validity({ notBefore: NOT_BEFORE, notAfter: NOT_AFTER }),
    subject: name(subject.cn),
    subjectPublicKeyInfo: AsnParser.parse(subject.pub.export({ type: 'spki', format: 'der' }), x509.SubjectPublicKeyInfo),
    extensions,
  });
  const cert = new x509.Certificate({
    tbsCertificate: tbs,
    signatureAlgorithm: new x509.AlgorithmIdentifier({ algorithm: ECDSA_WITH_SHA256 }),
    signatureValue: ab(signDer(issuer.key, AsnSerializer.serialize(tbs))),
  });
  return Buffer.from(AsnSerializer.serialize(cert));
}

function crl(issuer: Party, revoked: number[][]): string {
  const tbs = new x509.TBSCertList({
    version: 1,
    signature: new x509.AlgorithmIdentifier({ algorithm: ECDSA_WITH_SHA256 }),
    issuer: name(issuer.cn),
    thisUpdate: new x509.Time(NOT_BEFORE),
    nextUpdate: new x509.Time(NOT_AFTER),
  });
  if (revoked.length) {
    tbs.revokedCertificates = revoked.map(
      (serial) => new x509.RevokedCertificate({ userCertificate: ab(serial), revocationDate: new x509.Time(NOT_BEFORE) })
    );
  }
  const list = new x509.CertificateList({
    tbsCertList: tbs,
    signatureAlgorithm: new x509.AlgorithmIdentifier({ algorithm: ECDSA_WITH_SHA256 }),
    signature: ab(signDer(issuer.key, AsnSerializer.serialize(tbs))),
  });
  return Buffer.from(AsnSerializer.serialize(list)).toString('hex');
}

const pem = (der: Buffer) =>
  `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----\n`;

/** Re-sign a collateral JSON string with our signer, as raw r||s hex. */
function rawSig(key: crypto.KeyObject, text: string): string {
  return crypto.sign('sha256', Buffer.from(text, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }).toString('hex');
}

const PCK_SERIAL = [0x01, 0x23, 0x45];

function syntheticPki(revokePck: boolean) {
  const root = party('Test Root CA');
  root.cert = issue(root, root, [0x01], true);
  const pckCa = party('Test PCK CA');
  pckCa.cert = issue(pckCa, root, [0x02], true);
  const signer = party('Test TCB Signing');
  signer.cert = issue(signer, root, [0x03], false);
  const pck = party('Test PCK Certificate');
  pck.cert = issue(pck, pckCa, PCK_SERIAL, false);

  const collateral = {
    root_ca_crl: crl(root, []),
    pck_crl: crl(pckCa, revokePck ? [PCK_SERIAL] : []),
    pck_crl_issuer_chain: pem(pckCa.cert) + pem(root.cert),
    tcb_info_issuer_chain: pem(signer.cert) + pem(root.cert),
    tcb_info: COLLATERAL.tcb_info,
    tcb_info_signature: rawSig(signer.key, COLLATERAL.tcb_info),
    qe_identity_issuer_chain: pem(signer.cert) + pem(root.cert),
    qe_identity: COLLATERAL.qe_identity,
    qe_identity_signature: rawSig(signer.key, COLLATERAL.qe_identity),
    pck_certificate_chain: pem(pck.cert) + pem(pckCa.cert) + pem(root.cert),
  };
  return { rootDer: root.cert, collateral };
}

describe('the pinned verifier and a revoked PCK certificate', () => {
  // Loaded inside the tests, after the fetch stub is in place.
  const phala = () => require('@phala/dcap-qvl');

  it('rejects a quote whose PCK certificate is on an authenticated CRL', () => {
    const { rootDer, collateral } = syntheticPki(true);
    expect(() => phala().QuoteVerifier.newWithRootCa(rootDer).verify(QUOTE, collateral, NOW_SECS)).toThrow(
      /revoked/i
    );
  });

  it('gets past the chain when the PCK is not revoked (control)', () => {
    const { rootDer, collateral } = syntheticPki(false);
    // The quote is signed under Intel's PCK, not ours, so it still fails, but
    // on the QE report signature, after the revocation check has passed.
    expect(() => phala().QuoteVerifier.newWithRootCa(rootDer).verify(QUOTE, collateral, NOW_SECS)).toThrow(
      /QE report|signature/i
    );
    expect(() => phala().QuoteVerifier.newWithRootCa(rootDer).verify(QUOTE, collateral, NOW_SECS)).not.toThrow(
      /revoked/i
    );
  });
});

// ── What a collateral failure does to a session ───────────────────────

describe('a collateral failure fails the attestation closed', () => {
  it('turns a rejected CRL into an attestation error even when DCAP is not required', async () => {
    served.pck_crl = ATTACKER_EMPTY_PCK_CRL_HEX;
    // The quote is real; the signing key is any valid point, so the binding
    // checks fail too. The test only asks what DCAP contributed.
    const response = {
      nonce: '',
      model: 'test',
      intel_quote: Buffer.from(QUOTE).toString('hex'),
      signing_key: '04' + '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798' +
        '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
    } as AttestationResponse;
    const result = await verifyAttestation(response, new Uint8Array(32), {
      dcapVerifier: createDcapVerifier(PCCS),
      requireDcap: false,
    });
    expect(result.dcapVerified).toBe(false);
    expect(result.errors.some((e) => e.startsWith('DCAP verification failed'))).toBe(true);
  });
});
