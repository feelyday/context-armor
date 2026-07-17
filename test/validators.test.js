import test from "node:test";
import assert from "node:assert/strict";
import { isValidKoreanRrn, passesLuhn } from "../src/validators.js";

function makeLegacyRrn(firstTwelveDigits) {
  const weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
  const weighted = weights.reduce(
    (total, weight, index) => total + Number(firstTwelveDigits[index]) * weight,
    0,
  );
  return `${firstTwelveDigits}${(11 - (weighted % 11)) % 10}`;
}

test("passesLuhn validates card-shaped values without accepting repeated digits", () => {
  assert.equal(passesLuhn("4242 4242 4242 4242"), true);
  assert.equal(passesLuhn("4242 4242 4242 4241"), false);
  assert.equal(passesLuhn("0000 0000 0000 0000"), false);
});

test("isValidKoreanRrn checks date shape and the legacy checksum", () => {
  const generated = makeLegacyRrn("900101123456");
  assert.equal(isValidKoreanRrn(generated), true);
  assert.equal(isValidKoreanRrn(`${generated.slice(0, -1)}${(Number(generated.at(-1)) + 1) % 10}`), false);
  assert.equal(isValidKoreanRrn("991399-1234567"), false);
});
