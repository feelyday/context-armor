import { isLikelyPlaceholder, isValidIban, isValidKoreanRrn, passesLuhn } from "./validators.js";

export const severityRank = Object.freeze({
  none: 99,
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
});

function patternRule({
  id,
  title,
  severity,
  pattern,
  description,
  validate,
  capture = 0,
  tags = [],
}) {
  return { id, title, severity, pattern, description, validate, capture, tags };
}

export const contentRules = [
  patternRule({
    id: "SECRET_PRIVATE_KEY",
    title: "Private key",
    severity: "critical",
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    description: "A private key can grant direct access to systems or identities.",
    tags: ["secret", "credential"],
  }),
  patternRule({
    id: "SECRET_AWS_ACCESS_KEY",
    title: "AWS access key",
    severity: "critical",
    pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
    description: "An AWS access key identifier was found.",
    tags: ["secret", "cloud"],
  }),
  patternRule({
    id: "SECRET_GITHUB_TOKEN",
    title: "GitHub token",
    severity: "critical",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g,
    description: "A GitHub authentication token was found.",
    tags: ["secret", "source-control"],
  }),
  patternRule({
    id: "SECRET_ANTHROPIC_KEY",
    title: "Anthropic API key",
    severity: "critical",
    pattern: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{32,}\b/g,
    description: "An Anthropic API key was found.",
    tags: ["secret", "ai"],
  }),
  patternRule({
    id: "SECRET_OPENAI_KEY",
    title: "OpenAI API key",
    severity: "critical",
    pattern: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b/g,
    description: "An OpenAI-style API key was found.",
    tags: ["secret", "ai"],
  }),
  patternRule({
    id: "SECRET_GOOGLE_API_KEY",
    title: "Google API key",
    severity: "critical",
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    description: "A Google API key was found.",
    tags: ["secret", "cloud"],
  }),
  patternRule({
    id: "SECRET_SLACK_TOKEN",
    title: "Slack token",
    severity: "critical",
    pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    description: "A Slack token was found.",
    tags: ["secret", "messaging"],
  }),
  patternRule({
    id: "SECRET_STRIPE_LIVE_KEY",
    title: "Stripe live key",
    severity: "critical",
    pattern: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g,
    description: "A live Stripe secret or restricted key was found.",
    tags: ["secret", "payments"],
  }),
  patternRule({
    id: "SECRET_DATABASE_URL",
    title: "Database URL with credentials",
    severity: "critical",
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^/\s:@]+:[^@\s/]+@[^\s"'`]+/gi,
    description: "A database connection URL contains embedded credentials.",
    tags: ["secret", "database"],
  }),
  patternRule({
    id: "SECRET_JWT",
    title: "JSON Web Token",
    severity: "high",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    description: "A JWT may contain identity data or grant access.",
    tags: ["secret", "identity"],
  }),
  patternRule({
    id: "SECRET_PASSWORD_ASSIGNMENT",
    title: "Hard-coded password",
    severity: "high",
    pattern:
      /\b(?:password|passwd|pwd|secret)\s*(?:=|:)\s*["']?([^\s"',;}{]{7,})["']?/gi,
    capture: 1,
    validate: (value) => !isLikelyPlaceholder(value),
    description: "A password-like value appears to be hard-coded.",
    tags: ["secret", "credential"],
  }),
  patternRule({
    id: "PII_KR_RRN",
    title: "Korean resident registration number",
    severity: "critical",
    pattern: /\b\d{6}[- ]?[1-8]\d{6}\b/g,
    validate: isValidKoreanRrn,
    description: "A checksum-valid Korean resident registration number was found.",
    tags: ["pii", "korea", "identity"],
  }),
  patternRule({
    id: "PII_CREDIT_CARD",
    title: "Payment card number",
    severity: "critical",
    pattern:
      /(?<!\d)(?:\d{4}[ -]\d{4}[ -]\d{4}(?:[ -]\d{1,7})?|\d{4}[ -]\d{6}[ -]\d{5})(?!\d)/g,
    validate: passesLuhn,
    description: "A formatted, Luhn-valid payment card number was found.",
    tags: ["pii", "payments"],
  }),
  patternRule({
    id: "PII_IBAN",
    title: "International Bank Account Number",
    severity: "high",
    pattern: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b/gi,
    validate: isValidIban,
    description: "An ISO 13616 IBAN passed supported-country length and mod-97 validation.",
    tags: ["pii", "financial", "iban"],
  }),
  patternRule({
    id: "PII_US_SSN",
    title: "US Social Security number",
    severity: "high",
    pattern: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    description: "A hyphenated value matching a valid US SSN range was found.",
    tags: ["pii", "us", "identity"],
  }),
  patternRule({
    id: "PII_KR_PHONE",
    title: "Korean phone number",
    severity: "medium",
    pattern: /(?<!\d)(?:\+82[- ]?1[016789]|01[016789])[- ]?\d{3,4}[- ]?\d{4}(?!\d)/g,
    description: "A Korean mobile phone number was found.",
    tags: ["pii", "korea", "contact"],
  }),
  patternRule({
    id: "PII_EMAIL",
    title: "Email address",
    severity: "low",
    pattern: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b/gi,
    validate: (value) => !/\b(?:example\.(?:com|org|net)|test\.invalid)\b/i.test(value),
    description: "An email address was found.",
    tags: ["pii", "contact"],
  }),
];

export const filenameRules = [
  {
    id: "FILE_ENV",
    title: "Environment file",
    severity: "high",
    pattern: /(^|\/)\.env(?:\.|$)/i,
    description: "Environment files commonly contain credentials.",
  },
  {
    id: "FILE_PRIVATE_KEY",
    title: "Private key file",
    severity: "critical",
    pattern: /(^|\/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:pem|key|p12|pfx))$/i,
    description: "The filename indicates private-key material.",
  },
  {
    id: "FILE_CREDENTIALS",
    title: "Credential file",
    severity: "high",
    pattern:
      /(^|\/)(?:credentials?|secrets?|service[-_ ]?account)(?:\.[^/]*)?$/i,
    description: "The filename indicates credentials or secrets.",
  },
  {
    id: "FILE_AUTH_CONFIG",
    title: "Package registry authentication config",
    severity: "medium",
    pattern: /(^|\/)(?:\.npmrc|\.pypirc|\.netrc)$/i,
    description: "Package registry configuration can contain authentication tokens.",
  },
  {
    id: "FILE_IDENTITY_DOCUMENT_KR",
    title: "Korean identity document",
    severity: "high",
    pattern: /(?:주민등록|기본증명|가족관계|여권|운전면허)/i,
    description: "The filename indicates a Korean identity document.",
  },
  {
    id: "FILE_FINANCIAL_DOCUMENT_KR",
    title: "Korean financial document",
    severity: "medium",
    pattern: /(?:통장사본|계좌|세금|부가세|원천징수|급여)/i,
    description: "The filename indicates a financial or tax document.",
  },
  {
    id: "FILE_LEGAL_DOCUMENT_KR",
    title: "Korean legal document",
    severity: "medium",
    pattern: /(?:계약서|비밀유지|인감|등기부|사업자등록)/i,
    description: "The filename indicates a legal or registration document.",
  },
  {
    id: "FILE_DATABASE_DUMP",
    title: "Database dump",
    severity: "high",
    pattern: /\.(?:sql|sqlite3?|dump|bak)$/i,
    description: "Database exports can contain credentials and personal data.",
  },
];

export function clonePattern(pattern) {
  return new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);
}
