import { readFileSync } from "node:fs";
import { ECOSYSTEMS, type Ecosystem } from "./types.js";
import { findAllowFile, normalizeName } from "./allow.js";

/**
 * Advisories a project has looked at and accepts, so `scan` stays green in CI: the `ignore` list of the
 * `.foster.json` in the scanned folder or the nearest one above it.
 *
 *   { "ignore": [{ "package": "elliptic", "advisory": "GHSA-848j-6mx2-7j84", "reason": "only in tests", "until": "2027-06-01" }] }
 *
 * The file arrives with whatever repository was cloned, or with a pull request, so an entry names one
 * package and one advisory, known malware cannot be ignored, and every report lists what was.
 */
export interface IgnoreRule {
  ecosystem: Ecosystem | null;
  name: string;
  advisory: string;
  reason?: string;
  /** Last day the entry counts (YYYY-MM-DD, UTC). */
  until?: string;
}

const isDate = (s: string) => /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s)) && new Date(s).toISOString().startsWith(s);

/** One printable line: a reason ends up in terminals, pull request comments and agents' context. */
const oneLine = (s: string) => s.replace(/[\p{C}\s]+/gu, " ").trim().slice(0, 200);

function parseEntry(entry: unknown): IgnoreRule | null {
  if (!entry || typeof entry !== "object") return null;
  const e = entry as Record<string, unknown>;
  if (typeof e.package !== "string" || !/^[\w@./:~+-]{1,300}$/.test(e.package)) return null;
  if (typeof e.advisory !== "string" || !/^[\w.:-]{1,64}$/.test(e.advisory)) return null;
  if (e.until !== undefined && (typeof e.until !== "string" || !isDate(e.until))) return null;
  if (e.reason !== undefined && typeof e.reason !== "string") return null;
  const m = /^([a-z]+):(.+)$/.exec(e.package);
  const ecosystem = m && ECOSYSTEMS.includes(m[1] as Ecosystem) ? (m[1] as Ecosystem) : null;
  return { ecosystem, name: ecosystem ? m![2]! : e.package, advisory: e.advisory, reason: oneLine(e.reason ?? "") || undefined, until: e.until };
}

/** The entries that count today. A file or entry that cannot be used is left out, with a warning. */
export function loadIgnoreRules(dir: string, warnings: string[], now = new Date()): IgnoreRule[] {
  const file = findAllowFile(dir);
  if (!file) return [];
  let list: unknown;
  try {
    list = (JSON.parse(readFileSync(file, "utf8").replace(/^\uFEFF/, "")) as { ignore?: unknown } | null)?.ignore;
  } catch {
    warnings.push(".foster.json could not be read (is it valid JSON?): nothing is ignored");
    return [];
  }
  if (list === undefined) return [];
  if (!Array.isArray(list)) {
    warnings.push('.foster.json: "ignore" is not a list, so nothing is ignored');
    return [];
  }
  const today = now.toISOString().slice(0, 10);
  return list.flatMap((entry, i) => {
    const rule = parseEntry(entry);
    if (!rule) warnings.push(`.foster.json: ignore entry ${i + 1} is not used. It needs "package" (one name) and "advisory" (one id); "until" is a date like 2027-06-01`);
    else if (rule.until && rule.until < today) warnings.push(`.foster.json: ignore entry ${i + 1} (\`${rule.name}\`, ${rule.advisory}) ended on ${rule.until} and is not used any more`);
    else return [rule];
    return [];
  });
}

export function findIgnoreRule(rules: IgnoreRule[], ecosystem: Ecosystem, name: string, advisory: string): IgnoreRule | undefined {
  return rules.find(
    (r) =>
      (!r.ecosystem || r.ecosystem === ecosystem) &&
      r.advisory.toLowerCase() === advisory.toLowerCase() &&
      normalizeName(ecosystem, r.name) === normalizeName(ecosystem, name),
  );
}
