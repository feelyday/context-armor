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
