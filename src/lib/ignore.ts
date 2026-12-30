import { readFileSync } from "node:fs";
import { basename, dirname } from "node:path";
import { ECOSYSTEMS, type Ecosystem } from "./types.js";
import { findAllowFile, normalizeName } from "./allow.js";

/**
 * Advisories a project has looked at and accepts, so `scan` stays green in CI: the `ignore` list of the
 * `.foster.json` in the scanned folder or the nearest one above it.
 *
 *   { "ignore": [{ "package": "elliptic", "advisory": "GHSA-848j-6mx2-7j84", "reason": "only in tests", "until": "2027-06-01" }] }
 *
 * The file arrives with whatever repository was cloned, or with a pull request, so an entry names one
 * package and one advisory, known malware cannot be ignored, and the text, markdown and JSON reports list what was.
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
  const name = ecosystem ? m![2]! : e.package;
  if (name.lastIndexOf("@") > 0) return null; // "ip@2.0.1", as reports print it, would never match
  return { ecosystem, name, advisory: e.advisory, reason: oneLine(e.reason ?? "") || undefined, until: e.until };
}

/** A commit hash shortened; a branch or tag name as it is. */
export const shortRef = (ref: string) => ref.replace(/^([0-9a-f]{12})[0-9a-f]{28,}$/, "$1");

/** At most five, then how many more: a file with thousands of entries must not drown the report. */
export const firstFew = (list: (string | number)[]) => list.slice(0, 5).join(", ") + (list.length > 5 ? ` and ${list.length - 5} more` : "");

/**
 * The entries that count today. A file or entry that cannot be used is left out, with a warning.
 * With `since`, entries the change adds are named too: they may accept what is already installed, which a
 * report about new dependencies does not show.
 */
export function loadIgnoreRules(dir: string, warnings: string[], now = new Date(), since?: { ref: string; read: (dir: string, file: string) => { text: string | null; error?: string } }): IgnoreRule[] {
  const file = findAllowFile(dir);
  if (!file) return [];
  let text = "";
  try {
    text = readFileSync(file, "utf8");
  } catch {
    // a folder or an unreadable file: not valid JSON either
  }
  const rules = parseRules(text, warnings, now);
  const old = since && rules.length ? since.read(dirname(file), basename(file)) : undefined;
  if (since && old && !old.error) {
    const key = (r: IgnoreRule) => JSON.stringify([r.ecosystem, r.name, r.advisory, r.until]);
    const before = new Set(parseRules(old.text ?? "{}", [], now).map(key));
    const added = rules.filter((r) => !before.has(key(r)));
    if (added.length) warnings.push(`.foster.json: ${added.length} ignore ${added.length === 1 ? "entry" : "entries"} added or changed since ${shortRef(since.ref)}: ${firstFew(added.map((r) => `\`${r.name}\` \`${r.advisory}\``))}`);
  }
  return rules;
}

function parseRules(text: string, warnings: string[], now: Date): IgnoreRule[] {
  let list: unknown;
  try {
    list = (JSON.parse(text.replace(/^\uFEFF/, "")) as { ignore?: unknown } | null)?.ignore;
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
  const unusable: number[] = [];
  const ended: string[] = [];
  const rules: IgnoreRule[] = [];
  list.forEach((entry, i) => {
    const rule = parseEntry(entry);
    if (!rule) unusable.push(i + 1);
    else if (rule.until && rule.until < today) ended.push(`\`${rule.name}\` \`${rule.advisory}\` on ${rule.until}`);
    else rules.push(rule);
  });
  if (unusable.length) warnings.push(`.foster.json: not used: ignore entry ${firstFew(unusable)}. An entry needs "package" (one name, without a version) and "advisory" (one id); "until" is a date like 2027-06-01`);
  if (ended.length) warnings.push(`.foster.json: ignore entries that ended and are not used any more: ${firstFew(ended)}`);
  return rules;
}

export function findIgnoreRule(rules: IgnoreRule[], ecosystem: Ecosystem, name: string, advisory: string): IgnoreRule | undefined {
  return rules.find(
    (r) =>
      (!r.ecosystem || r.ecosystem === ecosystem) &&
      r.advisory.toLowerCase() === advisory.toLowerCase() &&
      normalizeName(ecosystem, r.name) === normalizeName(ecosystem, name),
  );
}
