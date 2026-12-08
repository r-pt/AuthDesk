import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { validateBase32, parseOtpAuthUri } from "../utils/base32.ts";

describe("validateBase32", () => {
  it("accepts valid base32 with spaces, dashes, lowercase, and padding", () => {
    const res = validateBase32(" jbsw y3dp-ehpk 3pxp==== ");
    assert.equal(res.valid, true);
    assert.equal(res.cleanLength, 16);
  });

  it("rejects empty or padding-only inputs", () => {
    assert.equal(validateBase32("   ").valid, false);
    const padOnly = validateBase32("====");
    assert.equal(padOnly.valid, false);
    assert.equal(padOnly.error, "empty");
  });

  it("rejects invalid base32 characters and reports offending char", () => {
    const res = validateBase32("JBSW1Y3DP");
    assert.equal(res.valid, false);
    assert.equal(res.error, "invalid_char");
    assert.equal(res.invalidChar, "1");
  });

  it("rejects impossible unpadded base32 lengths", () => {
    const res = validateBase32("ABC");
    assert.equal(res.valid, false);
    assert.equal(res.error, "invalid_length");
  });
});

describe("parseOtpAuthUri", () => {
  it("parses standard otpauth://totp URI with issuer prefix and params", () => {
    const parsed = parseOtpAuthUri(
      "otpauth://totp/GitHub:alice%40example.com?secret=jbsw%20y3dp-ehpk3pxp&issuer=GitHub&algorithm=SHA256&digits=8&period=60"
    );
    assert.deepEqual(parsed, {
      issuer: "GitHub",
      account: "alice@example.com",
      secret: "JBSWY3DPEHPK3PXP",
      algorithm: "SHA256",
      digits: 8,
      period: 60,
    });
  });

  it("clamps period and defaults unknown algorithm/digits", () => {
    const parsed = parseOtpAuthUri(
      "otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&algorithm=MD5&digits=7&period=999"
    );
    assert.deepEqual(parsed, {
      issuer: "Acme",
      account: "bob",
      secret: "JBSWY3DPEHPK3PXP",
      algorithm: "SHA1",
      digits: 6,
      period: 300,
    });
  });

  it("returns null for hotp or missing secret", () => {
    assert.equal(
      parseOtpAuthUri("otpauth://hotp/Test:user?secret=JBSWY3DPEHPK3PXP&counter=1"),
      null
    );
    assert.equal(parseOtpAuthUri("otpauth://totp/Test:user?issuer=Test"), null);
  });
});
