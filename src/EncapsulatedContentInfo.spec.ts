import { describe, it, assert } from "vitest";
import * as asn1js from "asn1js";
import * as pkijs from "./index";

const OID = pkijs.id_eContentType_TSTInfo;

function roundTrip(value: pkijs.EncapsulatedContentInfo): pkijs.EncapsulatedContentInfo {
  const encoded = value.toSchema().toBER();
  return new pkijs.EncapsulatedContentInfo({ schema: asn1js.fromBER(encoded).result });
}

describe("EncapsulatedContentInfo", () => {
  it("splits a primitive eContent OCTET STRING into a constructed one by default", () => {
    const content = new Uint8Array([1, 2, 3, 4]).buffer;
    const eci = new pkijs.EncapsulatedContentInfo({
      eContentType: OID,
      eContent: new asn1js.OctetString({ valueHex: content }),
    });

    assert.equal(eci.eContent!.idBlock.isConstructed, true);
    assert.equal(Buffer.from(eci.eContent!.getValue()).equals(Buffer.from(content)), true);
  });

  it("preserves the primitive (DER) eContent OCTET STRING when disableSplit is set", () => {
    const content = new Uint8Array([1, 2, 3, 4]).buffer;
    const eci = new pkijs.EncapsulatedContentInfo({
      eContentType: OID,
      eContent: new asn1js.OctetString({ valueHex: content }),
      disableSplit: true,
    });

    assert.equal(eci.eContent!.idBlock.isConstructed, false);
    assert.equal(Buffer.from(eci.eContent!.getValue()).equals(Buffer.from(content)), true);
  });

  it("encodes disableSplit eContent to identical DER bytes after a round trip", () => {
    const content = new Uint8Array(70000);
    content.forEach((_, index, array) => {
      array[index] = index & 0xff;
    });

    const eci = new pkijs.EncapsulatedContentInfo({
      eContentType: OID,
      eContent: new asn1js.OctetString({ valueHex: content.buffer }),
      disableSplit: true,
    });

    const encoded = eci.toSchema().toBER();
    const parsed = roundTrip(eci);

    assert.equal(parsed.eContent?.idBlock.isConstructed, false);
    assert.equal(Buffer.from(parsed.eContent!.getValue()).equals(Buffer.from(content)), true);
    assert.equal(Buffer.from(parsed.toSchema().toBER()).equals(Buffer.from(encoded)), true);
  });

  it("keeps an already constructed eContent OCTET STRING unchanged", () => {
    const content = new Uint8Array([1, 2, 3, 4]).buffer;
    const constructed = new asn1js.OctetString({
      idBlock: { isConstructed: true },
      isConstructed: true,
    });
    constructed.valueBlock.value.push(new asn1js.OctetString({ valueHex: content }));

    const eci = new pkijs.EncapsulatedContentInfo({
      eContentType: OID,
      eContent: constructed,
      disableSplit: true,
    });

    assert.equal(eci.eContent, constructed);
    assert.equal(Buffer.from(eci.eContent!.getValue()).equals(Buffer.from(content)), true);
  });
});
