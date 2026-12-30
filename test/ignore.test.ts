import { cpSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { findIgnoreRule, loadIgnoreRules } from "../src/lib/ignore.js";
import { formatMarkdown, formatSarif, formatText } from "../src/lib/report.js";
import { analyzeDependencies, scanProject, shouldFail } from "../src/lib/scan.js";
import type { Dependency } from "../src/lib/types.js";

const fixtures = join(__dirname, "fixtures");
const offline = { offline: true, registryFile: join(fixtures, "registry.json"), indexFile: join(fixtures, "index.json") };
const IP = { package: "ip", advisory: "GHSA-2p57-rm9w-gvfp" };
const dep = (name: string, version: string): Dependency => ({ ecosystem: "npm", name, version, direct: true, source: "test" });

/** The npm-v3 fixture (ip@2.0.1 is orphaned and vulnerable) with this .foster.json. */
function project(config: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), "foster-ignore-"));
  cpSync(join(fixtures, "npm-v3"), dir, { recursive: true });
  writeFileSync(join(dir, ".foster.json"), typeof config === "string" ? config : JSON.stringify(config));
  return dir;
}

afterEach(() => vi.unstubAllGlobals());

describe("the ignore list in .foster.json", () => {
  it("leaves an accepted advisory out of the findings, and says so in every report", async () => {
    const dir = project({ ignore: [{ ...IP, reason: "only in tests", until: "2999-01-01" }] });
    const result = await scanProject(dir, offline);
    expect(result.findings.map((f) => `${f.kind}:${f.dependency.name}`)).toEqual(["orphaned:ip", "orphaned:utils-merge"]);
    expect(shouldFail(result.findings, "unpatched")).toBe(false);
    expect(result.ignored).toEqual([{ ecosystem: "npm", package: "ip", version: "2.0.1", advisory: IP.advisory, severity: "HIGH", reason: "only in tests", until: "2999-01-01" }]);
    expect(formatText(result)).toContain("1 advisory ignored by .foster.json:\n- ip@2.0.1 GHSA-2p57-rm9w-gvfp [HIGH]: only in tests (until 2999-01-01)");
    expect(formatMarkdown(result)).toContain("- `ip@2.0.1` GHSA-2p57-rm9w-gvfp [HIGH]: `only in tests` (until 2999-01-01)");
    expect(formatSarif(result, "0", dir)).not.toContain(IP.advisory);
    expect(formatText({ ...result, findings: [] })).toContain("1 advisory ignored");
    expect(formatMarkdown({ ...result, findings: [] })).toContain("1 advisory ignored");
  });

  it("reads the nearest file above the scanned folder, and matches the ecosystem and case of the id", async () => {
    const root = mkdtempSync(join(tmpdir(), "foster-ignore-"));
    mkdirSync(join(root, "app"));
    cpSync(join(fixtures, "npm-v3"), join(root, "app"), { recursive: true });
    const scan = (entry: object) => {
      writeFileSync(join(root, ".foster.json"), JSON.stringify({ ignore: [entry] }));
      return scanProject(join(root, "app"), offline);
    };
    expect((await scan({ package: "npm:ip", advisory: "ghsa-2p57-rm9w-gvfp" })).ignored).toHaveLength(1);
    expect((await scan({ package: "pypi:ip", advisory: IP.advisory })).ignored).toBeUndefined();
    expect((await scan({ package: "ip", advisory: "GHSA-xxxx-xxxx-xxxx" })).findings[0]?.kind).toBe("orphaned-vulnerable");
    const rules = [{ ecosystem: null, name: "Foo_Bar", advisory: "PYSEC-1" }];
    expect(findIgnoreRule(rules, "pypi", "foo-bar", "PYSEC-1")).toBeDefined();
    expect(findIgnoreRule(rules, "npm", "foo-bar", "PYSEC-1")).toBeUndefined();
  });

  it("stops after the until date", () => {
    const dir = project({ ignore: [{ ...IP, until: "2027-06-01" }] });
    const on = (day: string) => {
      const warnings: string[] = [];
      return { rules: loadIgnoreRules(dir, warnings, new Date(day)).length, warnings: warnings.join("\n") };
    };
    expect(on("2027-06-01T23:00:00Z")).toEqual({ rules: 1, warnings: "" });
    expect(on("2027-06-02T00:00:00Z")).toMatchObject({ rules: 0, warnings: expect.stringContaining("ended on 2027-06-01") });
  });

  it("uses no entry it cannot read exactly, and warns", () => {
    const bad = [{ package: "ip" }, { advisory: IP.advisory }, { package: "*", advisory: IP.advisory }, { package: "ip", advisory: "*" }, { ...IP, until: "soon" }, { ...IP, until: "2027-02-31" }, "ip", null];
    const warnings: string[] = [];
    expect(loadIgnoreRules(project({ ignore: bad }), warnings)).toEqual([]);
    expect(warnings).toHaveLength(bad.length);
    for (const config of ["{ nope", { ignore: IP }]) {
      const w: string[] = [];
      expect(loadIgnoreRules(project(config), w)).toEqual([]);
      expect(w).toHaveLength(1);
    }
    for (const config of [{ allow: ["x"] }, "null"]) {
      const w: string[] = [];
      expect(loadIgnoreRules(project(config), w)).toEqual([]);
      expect(w).toEqual([]);
    }
  });

  it("keeps a reason to one plain line: it reaches pull request comments and terminals", async () => {
    const result = await scanProject(project({ ignore: [{ ...IP, reason: "ok`\n\n# Heading @someone \u001b[31m\u202e" + "x".repeat(500) }] }), offline);
    const line = formatMarkdown(result).split("\n").find((l) => l.includes(IP.advisory))!;
    expect(line).toMatch(/: `ok' # Heading @someone \[31m x+`$/);
    expect(line.length).toBeLessThan(270);
  });

  it("drops a patch only when everything it fixes is ignored", async () => {
    const scan = (advisories: string[]) =>
      analyzeDependencies([dep("ip", "2.0.1")], { ...offline, includeStaged: true, ignore: advisories.map((advisory) => ({ ecosystem: null, name: "ip", advisory })) });
    expect((await scan([]))[0]?.kind).toBe("patch-available");
    expect((await scan(["GHSA-other"]))[0]?.kind).toBe("patch-available");
    expect((await scan([IP.advisory]))[0]?.kind).toBe("orphaned");
  });

  it("never ignores known malware, and still reports the advisories next to an ignored one", async () => {
    const vuln = (id: string, summary: string, extra = {}) => ({
      id,
      summary,
      database_specific: { severity: "HIGH" },
      affected: [{ package: { name: "evil", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }],
      ...extra,
    });
    let vulns = [vuln("MAL-2026-1", "Malicious code in evil (npm)"), vuln("GHSA-aaaa-aaaa-aaaa", "Bug A")];
    vi.stubGlobal("fetch", async (url: string) => {
      const body = String(url).includes("querybatch") ? { results: [{ vulns: vulns.map(({ id }) => ({ id })) }] } : vulns.find((v) => String(url).endsWith(v.id));
      return new Response(JSON.stringify(body ?? {}), { status: body ? 200 : 404 });
    });
    const ignore = ["MAL-2026-1", "GHSA-aaaa-aaaa-aaaa"].map((advisory) => ({ ecosystem: null, name: "evil", advisory }));
    const opts = { registryFile: offline.registryFile, indexFile: offline.indexFile, deep: false, ignore };
    const ignored: never[] = [];
    const malware = await analyzeDependencies([dep("evil", "1.0.0")], opts, [], ignored);
    expect(malware).toMatchObject([{ kind: "malicious", severity: "CRITICAL" }]);
    expect(shouldFail(malware, "malicious")).toBe(true);
    expect(ignored).toMatchObject([{ advisory: "GHSA-aaaa-aaaa-aaaa" }]);

    vulns = [vuln("GHSA-aaaa-aaaa-aaaa", "Bug A"), vuln("GHSA-bbbb-bbbb-bbbb", "Bug B")];
    const rest = await analyzeDependencies([dep("evil", "2.0.0")], opts);
    expect(rest).toHaveLength(1);
    expect(rest[0]).toMatchObject({ kind: "unpatched-vulnerable", advisories: [{ id: "GHSA-bbbb-bbbb-bbbb" }] });
  });
});
