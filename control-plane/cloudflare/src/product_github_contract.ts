const GITHUB_REPOSITORY_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
export function canonicalGithubRepositoryFullName(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const normalized = value.trim();
  if (normalized.length < 3 || normalized.length > 140 || !GITHUB_REPOSITORY_RE.test(normalized)) return null;
  return normalized.toLowerCase();
}
