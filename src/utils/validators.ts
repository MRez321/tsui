const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX64_RE = /^[0-9a-f]{64}$/i;

export function isUuid(value?: string | null): boolean {
  if (!value) return false;
  return UUID_RE.test(value.trim());
}

export function isSha256(value?: string | null): boolean {
  if (!value) return false;
  return HEX64_RE.test(value.trim());
}

export function validateTimeWindow(
  fromIso?: string,
  toIso?: string,
  maxDays = 30
): string | null {
  if (!fromIso || !toIso) return null;
  const start = new Date(fromIso).getTime();
  const end = new Date(toIso).getTime();
  if (Number.isNaN(start) || Number.isNaN(end)) {
    return 'Provide valid ISO-8601 start and end timestamps.';
  }
  if (end <= start) {
    return 'End time must be after start time.';
  }
  const spanDays = (end - start) / (1000 * 60 * 60 * 24);
  if (spanDays > maxDays) {
    return `Time range cannot exceed ${maxDays} days (selected ${Math.ceil(spanDays)} days).`;
  }
  return null;
}

export function validateReason(reason?: string, minLength = 3, maxLength = 1000): string | null {
  const trimmed = (reason || '').trim();
  if (trimmed.length < minLength) {
    return `Reason must be at least ${minLength} characters.`;
  }
  if (trimmed.length > maxLength) {
    return `Reason cannot exceed ${maxLength} characters.`;
  }
  return null;
}

export function validateScoringWeights(weights: Record<string, number>): {
  total: number;
  valid: boolean;
  error: string | null;
} {
  const entries = Object.entries(weights);
  let total = 0;
  for (const [key, val] of entries) {
    const num = Number(val);
    if (!Number.isFinite(num) || num < 0 || !Number.isInteger(num)) {
      return { total: 0, valid: false, error: `Weight for "${key}" must be a non-negative integer.` };
    }
    total += num;
  }
  if (total !== 1000) {
    return { total, valid: false, error: `Family weights must sum to 1000 (currently ${total}).` };
  }
  return { total, valid: true, error: null };
}

export function validateTtlSeconds(ttl: number): string | null {
  if (!Number.isInteger(ttl) || ttl < 60 || ttl > 86400) {
    return 'TTL must be an integer between 60 and 86,400 seconds.';
  }
  return null;
}

export function validatePassword(password: string, minLength = 12): string | null {
  if (!password || password.length < minLength) {
    return `Password must be at least ${minLength} characters.`;
  }
  if (password.length > 1024) {
    return 'Password cannot exceed 1024 characters.';
  }
  return null;
}

export function safeJsonParse<T = unknown>(text: string): { ok: true; value: T } | { ok: false; error: string } {
  try {
    return { ok: true, value: JSON.parse(text) as T };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Invalid JSON' };
  }
}

export function neutralizeCsvCell(value: unknown): string {
  const str = String(value ?? '');
  const trimmed = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(trimmed)) {
    return `"${trimmed.replace(/"/g, '""')}"`;
  }
  return trimmed;
}
