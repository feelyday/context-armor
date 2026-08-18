import test from "node:test";
import assert from "node:assert/strict";
import {
  IBAN_COUNTRY_LENGTHS,
  isValidIban,
  isValidKoreanRrn,
  passesLuhn,
} from "../src/validators.js";

function makeLegacyRrn(firstTwelveDigits) {
  const weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
  const weighted = weights.reduce(
    (total, weight, index) => total + Number(firstTwelveDigits[index]) * weight,
    0,
  );
  return `${firstTwelveDigits}${(11 - (weighted % 11)) % 10}`;
}

function compactIban(value) {
  return value.replace(/\s+/g, "");
}

function mod97(value) {
  let carry = 0;
  for (const character of value) {
    if (character >= "0" && character <= "9") {
      carry = (carry * 10 + character.charCodeAt(0) - 48) % 97;
      continue;
    }
    const numericValue = character.charCodeAt(0) - 55;
    for (const digit of String(numericValue)) {
      carry = (carry * 10 + digit.charCodeAt(0) - 48) % 97;
    }
  }
  return carry;
}

function makeSyntheticIban(countryCode, bban) {
  const checkInput = `${bban}${countryCode.toUpperCase()}00`;
  const checkDigits = String(98 - mod97(checkInput)).padStart(2, "0");
  return `${countryCode.toUpperCase()}${checkDigits}${bban}`;
}

function flipLastDigit(value) {
  const characters = compactIban(value).split("");
  for (let index = characters.length - 1; index >= 0; index -= 1) {
    if (/\d/.test(characters[index])) {
      characters[index] = String((Number(characters[index]) + 1) % 10);
      return characters.join("");
    }
  }
  throw new Error("fixture has no digit to mutate");
}

function transposeAdjacentCharacters(value) {
  const characters = compactIban(value).split("");
  for (let index = 4; index < characters.length - 1; index += 1) {
    if (characters[index] !== characters[index + 1]) {
      [characters[index], characters[index + 1]] = [characters[index + 1], characters[index]];
      return characters.join("");
    }
  }
  throw new Error("fixture has no distinct adjacent characters to transpose");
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

test("isValidIban validates supported country lengths and mod-97 without big integers", () => {
  const examples = [
    makeSyntheticIban("DE", "100000000000000000"),
    makeSyntheticIban("GB", "TEST00000000000000"),
    makeSyntheticIban("FR", "00000000000SYNTHETIC000"),
    makeSyntheticIban("ES", "0000000000SYNTHETIC0"),
    makeSyntheticIban("NL", "TEST0000000000"),
  ];

  assert.equal(new Set(examples.map((iban) => iban.slice(0, 2))).size, 5);
  for (const iban of examples) {
    assert.equal(isValidIban(iban), true);
    assert.equal(isValidIban(flipLastDigit(iban)), false);
    assert.equal(isValidIban(transposeAdjacentCharacters(iban)), false);
  }
  assert.equal(Object.keys(IBAN_COUNTRY_LENGTHS).length >= 5, true);

  assert.equal(isValidIban("ZZ33BUKB20201555555555"), false);
  assert.equal(isValidIban("GB33BUKB2020155555555"), false);
  assert.equal(isValidIban("GB33BUKB20201555555554"), false);
  assert.equal(isValidIban("GB33BUKB2020155555555!"), false);
});
