import { describe, it, assert } from "vitest";
import * as asn1js from "asn1js";
import * as pkijs from "./index";
import { createTSPResp, verifyTSPResp } from "../test/scenarios/TimeStampResp";
import { createSelfSignedCertificate } from "../test/utils";

describe("TSP Response Complex Example", () => {
  const hashAlgs = ["SHA-1", "SHA-256", "SHA-384", "SHA-512"];
  const signAlgs = ["RSASSA-PKCS1-V1_5", "ECDSA", "RSA-PSS"];

  signAlgs.forEach((signAlg) => {
    hashAlgs.forEach((hashAlg) => {
      it(`${hashAlg} + ${signAlg}`, async () => {
        const tsp = await createTSPResp(hashAlg, signAlg);
        assert.doesNotThrow(() => {
          pkijs.TimeStampResp.fromBER(tsp.tspResponse.toSchema().toBER());
        });

        const result = await verifyTSPResp(tsp);
        assert.equal(result, true, "TSP Response must be verified successfully");
      });
    });
  });
});

describe("TSP Response with eContent passed to the EncapsulatedContentInfo constructor", () => {
  // The constructor stores eContent as a constructed OCTET STRING, and toSchema() encodes it that way.
  it("verifies before and after a DER round trip", async () => {
    const data = new Uint8Array([1, 2, 3, 4]).buffer;
    const { certificate, privateKey } = await createSelfSignedCertificate("SHA-256", "ECDSA");

    const tstInfo = new pkijs.TSTInfo({
      version: 1,
      policy: "1.2.3.4.1",
      messageImprint: await pkijs.MessageImprint.create("SHA-256", data),
      serialNumber: new asn1js.Integer({ value: 1 }),
      genTime: new Date(),
    });
    const signedData = new pkijs.SignedData({
      version: 3,
      encapContentInfo: new pkijs.EncapsulatedContentInfo({
        eContentType: pkijs.id_eContentType_TSTInfo,
        eContent: new asn1js.OctetString({ valueHex: tstInfo.toSchema().toBER() }),
      }),
      signerInfos: [
        new pkijs.SignerInfo({
          version: 1,
          sid: new pkijs.IssuerAndSerialNumber({ issuer: certificate.issuer, serialNumber: certificate.serialNumber }),
        }),
      ],
      certificates: [certificate],
    });
    await signedData.sign(privateKey, 0, "SHA-256");

    const response = new pkijs.TimeStampResp({
      status: new pkijs.PKIStatusInfo({ status: pkijs.PKIStatus.granted }),
      timeStampToken: new pkijs.ContentInfo({ contentType: pkijs.ContentInfo.SIGNED_DATA, content: signedData.toSchema(true) }),
    });
    const params = { signer: 0, data, trustedCerts: [certificate] };

    assert.equal(await response.verify(params), true);
    assert.equal(await pkijs.TimeStampResp.fromBER(response.toSchema().toBER()).verify(params), true);
  });

  it("keeps the original primitive OCTET STRING (DER) with disableSplit and survives a round trip", async () => {
    const data = new Uint8Array([1, 2, 3, 4]).buffer;
    const { certificate, privateKey } = await createSelfSignedCertificate("SHA-256", "ECDSA");

    const tstInfo = new pkijs.TSTInfo({
      version: 1,
      policy: "1.2.3.4.1",
      messageImprint: await pkijs.MessageImprint.create("SHA-256", data),
      serialNumber: new asn1js.Integer({ value: 1 }),
      genTime: new Date(),
    });
    const tstInfoRaw = tstInfo.toSchema().toBER();

    const encapContentInfo = new pkijs.EncapsulatedContentInfo({
      eContentType: pkijs.id_eContentType_TSTInfo,
      eContent: new asn1js.OctetString({ valueHex: tstInfoRaw }),
      disableSplit: true,
    });

    // disableSplit must preserve the DER (primitive) OCTET STRING instead of
    // re-encoding it as a constructed one.
    assert.equal(encapContentInfo.eContent?.idBlock.isConstructed, false);
    const encodedOnce = encapContentInfo.toSchema().toBER();
    const encodedTwice = new pkijs.EncapsulatedContentInfo({ schema: asn1js.fromBER(encodedOnce).result }).toSchema().toBER();
    assert.equal(Buffer.from(encodedOnce).equals(Buffer.from(encodedTwice)), true);

    const signedData = new pkijs.SignedData({
      version: 3,
      encapContentInfo,
      signerInfos: [
        new pkijs.SignerInfo({
          version: 1,
          sid: new pkijs.IssuerAndSerialNumber({ issuer: certificate.issuer, serialNumber: certificate.serialNumber }),
        }),
      ],
      certificates: [certificate],
    });
    await signedData.sign(privateKey, 0, "SHA-256");

    const response = new pkijs.TimeStampResp({
      status: new pkijs.PKIStatusInfo({ status: pkijs.PKIStatus.granted }),
      timeStampToken: new pkijs.ContentInfo({ contentType: pkijs.ContentInfo.SIGNED_DATA, content: signedData.toSchema(true) }),
    });

    // The whole time-stamp response must encode to identical bytes after a
    // parse/encode round trip, and the signature must verify before and after.
    const params = { signer: 0, data, trustedCerts: [certificate] };
    const responseRaw = response.toSchema().toBER();
    const roundTripped = pkijs.TimeStampResp.fromBER(responseRaw);

    assert.equal(Buffer.from(responseRaw).equals(Buffer.from(roundTripped.toSchema().toBER())), true);
    assert.equal(await response.verify(params), true);
    assert.equal(await roundTripped.verify(params), true);
  });
});
