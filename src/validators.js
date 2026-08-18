export function passesLuhn(value) {
  const digits = String(value).replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) {
    return false;
  }

  let sum = 0;
  let doubleDigit = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);
    if (doubleDigit) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

export const IBAN_COUNTRY_LENGTHS = Object.freeze({
  AD: 24,
  AE: 23,
  AL: 28,
  AT: 20,
  AZ: 28,
  BA: 20,
  BE: 16,
  BG: 22,
  BH: 22,
  BI: 27,
  BR: 29,
  BY: 28,
  CH: 21,
  CR: 22,
  CY: 28,
  CZ: 24,
  DE: 22,
  DJ: 27,
  DK: 18,
  DO: 28,
  EE: 20,
  EG: 29,
  ES: 24,
  FI: 18,
  FK: 18,
  FO: 18,
  FR: 27,
  GB: 22,
  GE: 22,
  GI: 23,
  GL: 18,
  GR: 27,
  GT: 28,
  HN: 28,
  HR: 21,
  HU: 28,
  IE: 22,
  IL: 23,
  IQ: 23,
  IS: 26,
  IT: 27,
  JO: 30,
  KW: 30,
  KZ: 20,
  LB: 28,
  LC: 32,
  LI: 21,
  LT: 20,
  LU: 20,
  LV: 21,
  LY: 25,
  MC: 27,
  MD: 24,
  ME: 22,
  MK: 19,
  MN: 20,
  MR: 27,
  MT: 31,
  MU: 30,
  NI: 28,
  NL: 18,
  NO: 15,
  OM: 23,
  PK: 24,
  PL: 28,
  PS: 29,
  PT: 25,
  QA: 29,
  RO: 24,
  RS: 22,
  RU: 33,
  SA: 24,
  SC: 31,
  SD: 18,
  SE: 24,
  SI: 19,
  SK: 24,
  SM: 27,
  SO: 23,
  ST: 25,
  SV: 28,
  TL: 23,
  TN: 24,
  TR: 26,
  UA: 29,
  VA: 22,
  VG: 24,
  XK: 20,
  YE: 30,
});

function updateMod97(carry, digit) {
  return (carry * 10 + digit) % 97;
}

export function isValidIban(value) {
  const normalized = String(value).replace(/\s+/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(normalized)) return false;

  const expectedLength = IBAN_COUNTRY_LENGTHS[normalized.slice(0, 2)];
  if (!expectedLength || normalized.length !== expectedLength) return false;

  let carry = 0;
  const rearranged = `${normalized.slice(4)}${normalized.slice(0, 4)}`;
  for (const character of rearranged) {
    if (character >= "0" && character <= "9") {
      carry = updateMod97(carry, character.charCodeAt(0) - 48);
      continue;
    }

    const numericValue = character.charCodeAt(0) - 55;
    if (numericValue < 10 || numericValue > 35) return false;
    for (const digit of String(numericValue)) {
      carry = updateMod97(carry, digit.charCodeAt(0) - 48);
    }
  }

  return carry === 1;
}

export function isValidKoreanRrn(value) {
  const digits = String(value).replace(/\D/g, "");
  if (digits.length !== 13 || /^(\d)\1+$/.test(digits)) return false;

  const month = Number(digits.slice(2, 4));
  const day = Number(digits.slice(4, 6));
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;

  const weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
  const weighted = weights.reduce(
    (total, weight, index) => total + Number(digits[index]) * weight,
    0,
  );
  const legacyCheck = (11 - (weighted % 11)) % 10;
  return legacyCheck === Number(digits[12]);
}

export function isLikelyPlaceholder(value) {
  const normalized = String(value).trim().toLowerCase();
  return (
    normalized.length === 0 ||
    /^(example|sample|test|dummy|placeholder|changeme|your[_-]|xxx|todo|null|undefined)/.test(
      normalized,
    ) ||
    /^\$\{[^}]+\}$/.test(normalized) ||
    /^<[^>]+>$/.test(normalized)
  );
}
