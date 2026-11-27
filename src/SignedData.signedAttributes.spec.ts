import * as asn1js from "asn1js";
import { describe, it, expect } from "vitest";
import * as pkijs from "./index";
import * as utils from "../test/utils";

const contentType = "1.2.840.113549.1.9.3";
const messageDigest = "1.2.840.113549.1.9.4";
const signingTime = "1.2.840.113549.1.9.5";

function createAttributes(digest: ArrayBuffer): pkijs.Attribute[] {
  return [
    new pkijs.Attribute({
      type: contentType,
      values: [new asn1js.ObjectIdentifier({ value: "1.2.840.113549.1.7.1" })],
    }),
    new pkijs.Attribute({
      type: messageDigest,
      values: [new asn1js.OctetString({ valueHex: digest })],
    }),
    new pkijs.Attribute({
      type: signingTime,
      values: [new asn1js.UTCTime({ valueDate: new Date("2026-01-01T00:00:00Z") })],
    }),
  ];
}

function encode(signedData: pkijs.SignedData): ArrayBuffer {
  return new pkijs.ContentInfo({
    contentType: pkijs.ContentInfo.SIGNED_DATA,
    content: signedData.toSchema(true),
  })
    .toSchema()
    .toBER(false);
}

function parse(encoded: ArrayBuffer): pkijs.SignedData {
  return new pkijs.SignedData({
    schema: pkijs.ContentInfo.fromBER(encoded).content,
  });
}

describe("SignedData signed attributes binding", () => {
  it("rejects reordered attributes that still carry the previous encoding", async () => {
    const crypto = pkijs.getCrypto(true);
    const data = new Uint8Array([1, 2, 3, 4]).buffer;
    const { certificate, privateKey } = await utils.createSelfSignedCertificate("SHA-256", "RSASSA-PKCS1-V1_5");

    const signedData = new pkijs.SignedData({
      version: 1,
      encapContentInfo: new pkijs.EncapsulatedContentInfo({ eContentType: "1.2.840.113549.1.7.1" }),
      signerInfos: [
        new pkijs.SignerInfo({
          version: 1,
          sid: new pkijs.IssuerAndSerialNumber({ issuer: certificate.issuer, serialNumber: certificate.serialNumber }),
          signedAttrs: new pkijs.SignedAndUnsignedAttributes({
            type: 0,
            attributes: createAttributes(await crypto.digest({ name: "SHA-256" }, data)),
          }),
        }),
      ],
      certificates: [certificate],
    });
    await signedData.sign(privateKey, 0, "SHA-256", data);

    const parsed = parse(encode(signedData));
    const signedAttrs = parsed.signerInfos[0].signedAttrs!;

    // Only the order changes; the attribute values and the stale encoding stay.
    const [first, second, ...rest] = signedAttrs.attributes;
    signedAttrs.attributes = [second, first, ...rest];

    await expect(parsed.verify({ signer: 0, data, trustedCerts: [certificate] })).rejects.toThrow("Signed attributes do not match their encoded value");
  });

  it("rejects attributes that do not match the received encoding", async () => {
    const crypto = pkijs.getCrypto(true);
    const data1 = new Uint8Array([1, 2, 3, 4]).buffer;
    const data2 = new Uint8Array([5, 6, 7, 8]).buffer;
    const { certificate, privateKey } = await utils.createSelfSignedCertificate("SHA-256", "RSASSA-PKCS1-V1_5");

    const signedData = new pkijs.SignedData({
      version: 1,
      encapContentInfo: new pkijs.EncapsulatedContentInfo({ eContentType: "1.2.840.113549.1.7.1" }),
      signerInfos: [
        new pkijs.SignerInfo({
          version: 1,
          sid: new pkijs.IssuerAndSerialNumber({ issuer: certificate.issuer, serialNumber: certificate.serialNumber }),
          signedAttrs: new pkijs.SignedAndUnsignedAttributes({
            type: 0,
            attributes: createAttributes(await crypto.digest({ name: "SHA-256" }, data1)),
          }),
        }),
      ],
      certificates: [certificate],
    });
    await signedData.sign(privateKey, 0, "SHA-256", data1);

    const parsed = parse(encode(signedData));

    // Simulate a reused/cached signer whose attributes were replaced while the
    // previously received encoding is still attached to the object.
    parsed.signerInfos[0].signedAttrs!.attributes = createAttributes(await crypto.digest({ name: "SHA-256" }, data2));

    await expect(parsed.verify({ signer: 0, data: data2, trustedCerts: [certificate] })).rejects.toThrow("Signed attributes do not match their encoded value");
  });

  it("signs the current attributes instead of a parsed encoding", async () => {
    const crypto = pkijs.getCrypto(true);
    const data1 = new Uint8Array([1, 2, 3, 4]).buffer;
    const data2 = new Uint8Array([5, 6, 7, 8]).buffer;
    const { certificate, privateKey } = await utils.createSelfSignedCertificate("SHA-256", "RSASSA-PKCS1-V1_5");

    const signedData = new pkijs.SignedData({
      version: 1,
      encapContentInfo: new pkijs.EncapsulatedContentInfo({ eContentType: "1.2.840.113549.1.7.1" }),
      signerInfos: [
        new pkijs.SignerInfo({
          version: 1,
          sid: new pkijs.IssuerAndSerialNumber({ issuer: certificate.issuer, serialNumber: certificate.serialNumber }),
          signedAttrs: new pkijs.SignedAndUnsignedAttributes({
            type: 0,
            attributes: createAttributes(await crypto.digest({ name: "SHA-256" }, data1)),
          }),
        }),
      ],
      certificates: [certificate],
    });
    await signedData.sign(privateKey, 0, "SHA-256", data1);

    const reused = parse(encode(signedData));
    reused.signerInfos[0].signedAttrs!.attributes = createAttributes(await crypto.digest({ name: "SHA-256" }, data2));

    await reused.sign(privateKey, 0, "SHA-256", data2);

    // The in-memory object and the transmitted message both cover data2 now.
    await expect(reused.verify({ signer: 0, data: data2, trustedCerts: [certificate] })).resolves.toBe(true);

    const transmitted = parse(encode(reused));
    await expect(transmitted.verify({ signer: 0, data: data2, trustedCerts: [certificate] })).resolves.toBe(true);
    await expect(transmitted.verify({ signer: 0, data: data1, trustedCerts: [certificate] })).rejects.toThrow("Message digest doesn't match");
  });

  it("keeps two messages bound to their own attributes after a restart", async () => {
    const crypto = pkijs.getCrypto(true);
    const data1 = new Uint8Array([1, 2, 3, 4]).buffer;
    const data2 = new Uint8Array([5, 6, 7, 8]).buffer;
    const { certificate, privateKey } = await utils.createSelfSignedCertificate("SHA-256", "RSASSA-PKCS1-V1_5");

    const first = new pkijs.SignedData({
      version: 1,
      encapContentInfo: new pkijs.EncapsulatedContentInfo({ eContentType: "1.2.840.113549.1.7.1" }),
      signerInfos: [
        new pkijs.SignerInfo({
          version: 1,
          sid: new pkijs.IssuerAndSerialNumber({ issuer: certificate.issuer, serialNumber: certificate.serialNumber }),
          signedAttrs: new pkijs.SignedAndUnsignedAttributes({
            type: 0,
            attributes: createAttributes(await crypto.digest({ name: "SHA-256" }, data1)),
          }),
        }),
      ],
      certificates: [certificate],
    });
    await first.sign(privateKey, 0, "SHA-256", data1);
    const message1 = encode(first);

    // The service caches the parsed first message and reuses it for the second.
    const template = parse(message1);
    template.signerInfos[0].signedAttrs!.attributes = createAttributes(await crypto.digest({ name: "SHA-256" }, data2));
    await template.sign(privateKey, 0, "SHA-256", data2);
    const message2 = encode(template);

    // A new process only has the transmitted messages.
    const restarted1 = parse(message1);
    const restarted2 = parse(message2);

    await expect(restarted1.verify({ signer: 0, data: data1, trustedCerts: [certificate] })).resolves.toBe(true);
    await expect(restarted2.verify({ signer: 0, data: data2, trustedCerts: [certificate] })).resolves.toBe(true);

    await expect(restarted1.verify({ signer: 0, data: data2, trustedCerts: [certificate] })).rejects.toThrow("Message digest doesn't match");
    await expect(restarted2.verify({ signer: 0, data: data1, trustedCerts: [certificate] })).rejects.toThrow("Message digest doesn't match");
  });

  it("does not mutate the certificate or signed attributes when verification fails", async () => {
    const crypto = pkijs.getCrypto(true);
    const data1 = new Uint8Array([1, 2, 3, 4]).buffer;
    const data2 = new Uint8Array([5, 6, 7, 8]).buffer;
    const { certificate, privateKey } = await utils.createSelfSignedCertificate("SHA-256", "RSASSA-PKCS1-V1_5");

    const signedData = new pkijs.SignedData({
      version: 1,
      encapContentInfo: new pkijs.EncapsulatedContentInfo({ eContentType: "1.2.840.113549.1.7.1" }),
      signerInfos: [
        new pkijs.SignerInfo({
          version: 1,
          sid: new pkijs.IssuerAndSerialNumber({ issuer: certificate.issuer, serialNumber: certificate.serialNumber }),
          signedAttrs: new pkijs.SignedAndUnsignedAttributes({
            type: 0,
            attributes: createAttributes(await crypto.digest({ name: "SHA-256" }, data1)),
          }),
        }),
      ],
      certificates: [certificate],
    });
    await signedData.sign(privateKey, 0, "SHA-256", data1);

    const parsed = parse(encode(signedData));
    const signerCertificate = parsed.certificates![0] as pkijs.Certificate;
    const tbs = signerCertificate.tbsView.slice();
    const signedAttrs = parsed.signerInfos[0].signedAttrs!;
    const encodedValue = signedAttrs.encodedValue.slice();

    signedAttrs.attributes = createAttributes(await crypto.digest({ name: "SHA-256" }, data2));
    const attributes = signedAttrs.attributes;

    await expect(parsed.verify({ signer: 0, data: data2, trustedCerts: [certificate] })).rejects.toThrow();

    expect(signerCertificate.tbsView).toEqual(tbs);
    expect(signedAttrs.encodedValue).toEqual(encodedValue);
    expect(signedAttrs.attributes).toBe(attributes);
  });
});
