import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { malwareNotice, notFoundHint, parseSpec, unconfirmed, versionExists } from "../src/lib/check.js";
import { unpatchedAdvisories } from "../src/lib/classify.js";
import { getPackage, mavenReleases, type RawPackage } from "../src/lib/ecosystems.js";
import type { IgnoreRule } from "../src/lib/ignore.js";
import { detectLockfiles, readDependencies } from "../src/lib/lockfile.js";
import { describeForDependency, isPatchedBuild, mavenFix, type OsvVuln } from "../src/lib/osv.js";
import { formatMarkdown, formatText } from "../src/lib/report.js";
import { analyzeDependencies, scanProject, summarize } from "../src/lib/scan.js";
import type { Dependency } from "../src/lib/types.js";
import { compareVersions, newestMavenRelease, pickMavenRelease, rangeIncludes } from "../src/lib/versions.js";

const fixtures = join(__dirname, "fixtures");
const offline = { offline: true, registryFile: join(fixtures, "registry.json"), indexFile: join(fixtures, "index.json") };
const dep = (name: string, version: string): Dependency => ({ ecosystem: "maven", name, version, direct: true, source: "gradle.lockfile" });
const vuln = (name: string, events: object[][], id = "GHSA-aaaa-aaaa-aaaa"): OsvVuln => ({
  id,
  summary: "Bug",
  affected: events.map((e) => ({ package: { ecosystem: "Maven", name }, ranges: [{ type: "ECOSYSTEM", events: e }] })) as OsvVuln["affected"],
});
afterEach(() => vi.unstubAllGlobals());

describe("Maven version order", () => {
  it("follows Maven, not semver", () => {
    const ascending = ["1.0-alpha-1", "1.0-beta-1", "1.0-m2", "1.0-rc1", "1.0-SNAPSHOT", "1.0", "1.0-sp", "1.0-android", "1.0-jre", "1.0-1", "1.0.1", "1.1", "1.10", "20040616"];
    for (let i = 1; i < ascending.length; i++) expect([ascending[i - 1], ascending[i], compareVersions(ascending[i - 1]!, ascending[i]!, "maven")]).toEqual([ascending[i - 1], ascending[i], -1]);
    for (const same of ["1", "1.0.0", "1.0.Final", "1.0.GA", "1.0.RELEASE", "1.0-ga"]) expect([same, compareVersions(same, "1.0", "maven")]).toEqual([same, 0]);
    expect(compareVersions("1.0-cr2", "1.0-rc2", "maven")).toBe(0);
    expect(compareVersions("1.0a1", "1.0-alpha-1", "maven")).toBe(0);
    expect(rangeIncludes(">= 4.0.0, < 4.1.94", "4.1.94.Final", "maven")).toBe(false);
  });

  it("moves to a final release for the same platform", () => {
    expect(pickMavenRelease(["32.0.0-android", "32.0.0-jre", "33.0.0-jre"], "31.1-jre")).toBe("32.0.0-jre");
    expect(pickMavenRelease(["32.0.0-android", "32.0.0-jre"], "31.1-android")).toBe("32.0.0-android");
    expect(pickMavenRelease(["12.8.2.jre8", "12.8.2.jre11"], "12.8.1.jre11")).toBe("12.8.2.jre11");
    expect(pickMavenRelease(["3.0.0-M1", "3.0.0-rc.2", "3.0.0"], "2.9")).toBe("3.0.0");
    expect(pickMavenRelease(["3.0.0-beta1"], "2.9")).toBe("3.0.0-beta1");
    expect(pickMavenRelease(["33.7.2-android", "33.7.2-jre"], "23.0")).toBe("33.7.2-jre"); // no suffix is the JRE build
    expect(pickMavenRelease(["1.0.0-M48", "1.0-2-1e49ccf"], "1.0.0-M47")).toBe("1.0.0-M48"); // not a build from a commit
    expect(newestMavenRelease(["2.10.0", "2.11.0.pr1"])).toBe("2.10.0");
  });
});

describe("Gradle lockfiles", () => {
  it("reads all three files and skips comments and the empty configurations", () => {
    const dir = join(fixtures, "gradle");
    const read = detectLockfiles(dir).flatMap((l) => readDependencies(dir, l));
    expect(read.map((d) => `${d.ecosystem}:${d.name}@${d.version} ${d.source}`)).toEqual([
      "maven:com.google.guava:guava@31.1-jre gradle.lockfile",
      "maven:io.netty:netty-common@4.1.90.Final gradle.lockfile",
      "maven:log4j:log4j@1.2.17 gradle.lockfile",
      "maven:org.yaml:snakeyaml@1.33 buildscript-gradle.lockfile",
    ]);
  });

  it("says that Java was not checked when only a build file is there, and stays quiet with a lockfile", async () => {
    const dir = mkdtempSync(join(tmpdir(), "foster-maven-"));
    writeFileSync(join(dir, "requirements.txt"), "flask==2.0.1\n");
    writeFileSync(join(dir, "pom.xml"), "<project/>");
    expect((await scanProject(dir, offline)).warnings.join(" ")).toMatch(/Java dependencies were not checked: `pom\.xml` .*mvn org\.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom/);
    expect((await scanProject(join(fixtures, "gradle"), offline)).warnings.join(" ")).not.toMatch(/Java/);
    const mixed = mkdtempSync(join(tmpdir(), "foster-maven-"));
    writeFileSync(join(mixed, "requirements.txt"), "flask==2.0.1\n");
    mkdirSync(join(mixed, "backend"));
    writeFileSync(join(mixed, "backend", "pom.xml"), "<project/>");
    const said = async (dir: string) => (await scanProject(dir, { ...offline, recursive: true })).warnings.find((w) => w.startsWith("Java")) ?? "";
    expect(await said(mixed)).toMatch(/: `backend\/pom\.xml` does not .* in `backend`, then .*--sbom \S*\/backend\/target\/bom\.json/);
    // one locked module says nothing about the others, and a locked build script nothing about the project
    const put = (file: string, text: string) => (mkdirSync(join(mixed, file, ".."), { recursive: true }), writeFileSync(join(mixed, file), text));
    put("locked/build.gradle", "dependencies {}");
    put("locked/gradle.lockfile", "a:b:1=x\n");
    put("my app/build.gradle", "dependencies {}");
    put("my app/buildscript-gradle.lockfile", "a:b:1=x\n");
    put("backend/module/pom.xml", "<project/>");
    put("plain/build.gradle", "apply plugin: 'base'");
    for (const d of ["odd/build.gradle", "odd/pom.xml", "odd/gradle.lockfile"]) mkdirSync(join(mixed, d), { recursive: true }); // folders
    put("a`$(id)/deep/pom.xml", "<project/>");
    expect(await said(mixed)).toMatch(/: `backend\/pom\.xml`, `my app\/build\.gradle`, `a\?\?\?id\?\/deep\/pom\.xml` do not list/);
  });

  it("does not take the empty lockfile of a multi-project build for the whole build", async () => {
    const dir = mkdtempSync(join(tmpdir(), "foster-maven-"));
    writeFileSync(join(dir, "settings.gradle"), "include 'app'\n");
    writeFileSync(join(dir, "gradle.lockfile"), "# comment\nempty=\n");
    const r = await scanProject(dir, offline);
    expect(r.warnings.join(" ")).toMatch(/Java dependencies were not checked: `settings\.gradle` .*use --recursive/);
    for (const text of [formatText(r), formatMarkdown(r)]) expect(text).toMatch(/Nothing was checked/);
    // a module without dependencies has an empty lockfile too
    mkdirSync(join(dir, "app"));
    for (const d of ["", "app"]) writeFileSync(join(dir, d, "build.gradle"), "dependencies { }\n");
    writeFileSync(join(dir, "app", "gradle.lockfile"), "a:b:1=x\n");
    expect((await scanProject(dir, { ...offline, recursive: true })).warnings.join(" ")).not.toMatch(/Java/);
    writeFileSync(join(dir, "settings.gradle"), "rootProject.name = 'x'\n");
    expect((await scanProject(dir, offline)).warnings.join(" ")).not.toMatch(/Java/);
  });

  it("does not repeat the Java warning on a pull request that changes no build file", async () => {
    const dir = mkdtempSync(join(tmpdir(), "foster-maven-"));
    const git = (...args: string[]) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false", ...args], { stdio: "pipe" });
    git("init", "-q");
    writeFileSync(join(dir, "requirements.txt"), "flask==2.0.1\n");
    writeFileSync(join(dir, "pom.xml"), "<project/>\n");
    git("add", ".");
    git("commit", "-qm", "x");
    expect((await scanProject(dir, { ...offline, since: "HEAD" })).warnings.join(" ")).not.toMatch(/Java/);
    writeFileSync(join(dir, "pom.xml"), "<project/>\r\n"); // checked out on Windows
    expect((await scanProject(dir, { ...offline, since: "HEAD" })).warnings.join(" ")).not.toMatch(/Java/);
    writeFileSync(join(dir, "pom.xml"), "<project> </project>");
    expect((await scanProject(dir, { ...offline, since: "HEAD" })).warnings.join(" ")).toMatch(/Java/);
  });

  it("names the module or version catalog a pull request changes, and does not call that no change", async () => {
    const dir = mkdtempSync(join(tmpdir(), "foster-maven-"));
    const git = (...args: string[]) => execFileSync("git", ["-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { stdio: "pipe" });
    const put = (file: string, text: string) => (mkdirSync(join(dir, file, ".."), { recursive: true }), writeFileSync(join(dir, file), text));
    git("init", "-q");
    for (const f of ["pom.xml", "service/pom.xml", "other/pom.xml"]) put(f, "<project/>\n");
    put("app/build.gradle", "dependencies { }\n");
    put("app/gradle/libs.versions.toml", "[versions]\n");
    for (const f of ["locked/build.gradle", "locked/gradle/libs.versions.toml"]) put(f, "dependencies = 1\n");
    put("locked/gradle.lockfile", "a:b:1=x\n");
    put("requirements.txt", "flask==2.0.1\n");
    git("add", ".");
    git("commit", "-qm", "x");
    const scan = async () => formatMarkdown(await scanProject(dir, { ...offline, recursive: true, since: "HEAD" }));
    expect(await scan()).toMatch(/No dependency changes\. ✅/);
    put("service/pom.xml", "<project><x/></project>\n");
    const module = await scan();
    expect(module).toMatch(/not checked: `service\/pom\.xml` does not list .*makeAggregateBom`, then `foster-oss scan --sbom \S*[^e]\/target\/bom\.json/);
    expect(module).toMatch(/Nothing was checked: Foster cannot read what changed/);
    expect(module).not.toMatch(/✅/);
    put("service/pom.xml", "<project/>\n");
    put("app/gradle/libs.versions.toml", "[versions]\nlog4j = '2.14.1'\n");
    expect(await scan()).toMatch(/not checked: `app\/gradle\/libs\.versions\.toml`/);
    put("app/gradle/libs.versions.toml", "[versions]\n");
    put("new/build.gradle", "dependencies { }\n"); // not added to git yet
    expect(await scan()).toMatch(/not checked: `new\/build\.gradle`/);
    git("add", ".");
    git("commit", "-qm", "y");
    put("locked/gradle/libs.versions.toml", "[versions]\n"); // its lockfile says what gets installed
    expect(await scan()).toMatch(/No dependency changes\. ✅/);
    // another repository inside: compared with its own history
    const inner = join(dir, "new", "inner");
    put("new/inner/pom.xml", "<project/>\n");
    execFileSync("git", ["init", "-q", inner]);
    execFileSync("git", ["-C", inner, "add", "."], { stdio: "pipe" });
    execFileSync("git", ["-C", inner, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x"]);
    expect(await scan()).toMatch(/No dependency changes\. ✅/);
    // a submodule does not have the outer repository's commit
    const outer = git("rev-parse", "HEAD").toString().trim();
    expect(formatMarkdown(await scanProject(dir, { ...offline, recursive: true, since: outer }))).toMatch(/No dependency changes\. ✅/);
    for (const f of ["pom.xml", "service/pom.xml", "other/pom.xml"]) put(f, "<project>2</project>\n");
    expect(await scan()).toMatch(/not checked: `pom\.xml` does not list/);
  }, 20_000); // dozens of git processes, about 4 s on Windows
});

describe("check", () => {
  it("says when nobody could be asked about malware, and does not claim to have asked Packagist", async () => {
    vi.stubGlobal("fetch", async () => new Response("down", { status: 400 }));
    const warnings: string[] = [];
    expect(await malwareNotice("npm", "crossenv", undefined, [], warnings)).toBeNull();
    expect(warnings.join()).toMatch(/could not ask OSV about known malware/);
    expect([unconfirmed("packagist", "1.0.0"), unconfirmed("maven", "1.0").length]).toEqual([[], 1]);
  });
});

describe("Java advisories", () => {
  it("counts a fix only when it was released under this name", () => {
    const v = vuln("log4j:log4j", [[{ introduced: "1.0.4" }, { fixed: "2.0" }]]);
    expect(describeForDependency(v, dep("log4j:log4j", "1.2.17"), ["1.2.16", "1.2.17"]).fixedVersions).toEqual([]);
    expect(describeForDependency(v, dep("log4j:log4j", "1.2.17")).fixedVersions).toEqual(["2.0"]); // Maven Central did not answer
  });

  it("does not offer a release that another line of the same advisory covers", () => {
    const v = vuln("s:core", [[{ introduced: "5.3.0" }, { fixed: "5.3.41" }], [{ introduced: "6.0.0" }, { fixed: "6.0.25" }]]);
    expect(describeForDependency(v, dep("s:core", "5.3.35"), ["5.3.35", "5.3.39", "6.0.0", "6.0.24", "6.0.25", "6.1.0"]).fixedVersions).toEqual(["6.0.25", "6.1.0"]);
  });

  it("does not take a pre-release of the next affected line, or another platform's build of it, for a fix", () => {
    const jetty = vuln("j:jaspi", [[{ introduced: "9.4.0" }, { fixed: "9.4.59" }], [{ introduced: "10.0.0" }, { fixed: "10.0.27" }]]);
    expect(describeForDependency(jetty, dep("j:jaspi", "9.4.58"), ["9.4.58", "10.0.0-alpha0", "10.0.0", "10.0.26"]).fixedVersions).toEqual([]);
    const mssql = vuln("m:jdbc", [[{ introduced: "12.8.0.jre11" }, { fixed: "12.8.2.jre11" }], [{ introduced: "12.10.0.jre11" }, { fixed: "12.10.2.jre11" }]]);
    const releases = ["12.8.1.jre8", "12.8.1.jre11", "12.8.2.jre8", "12.8.2.jre11", "12.10.0.jre8", "12.10.0.jre11", "12.10.2.jre8", "12.10.2.jre11"];
    expect(describeForDependency(mssql, dep("m:jdbc", "12.8.1.jre8"), releases).fixedVersions).toEqual(["12.8.2.jre8", "12.8.2.jre11", "12.10.2.jre8", "12.10.2.jre11"]);
    expect(mavenFix([describeForDependency(mssql, dep("m:jdbc", "12.8.1.jre8"), releases)], releases, "12.8.1.jre8")).toBe("12.8.2.jre8");
    expect([isPatchedBuild(mssql, dep("m:jdbc", "12.8.2.jre8")), isPatchedBuild(mssql, dep("m:jdbc", "12.8.1.jre8"))]).toEqual([true, false]);
  });

  it("moves past a real fix, not to an old line the advisory says nothing about", () => {
    const boot = vuln("s:boot", [[{ introduced: "2.7.0" }, { last_affected: "2.7.18" }], [{ introduced: "3.3.0" }, { fixed: "3.3.11" }], [{ introduced: "3.4.0" }, { fixed: "3.4.5" }]]);
    const fix = (releases: string[], installed = "2.7.18", v = boot) => mavenFix([describeForDependency(v, dep(v.affected![0]!.package!.name!, installed), releases)], releases, installed);
    expect(fix(["2.7.18", "3.0.0", "3.2.12", "3.3.0", "3.3.11", "3.4.5"])).toBe("3.3.11");
    expect(fix(["2.7.18", "2.7.19", "3.0.0", "3.3.11"])).toBe("2.7.19"); // the same line went on
    expect(fix(["2.7.18", "3.0.0", "3.3.0"])).toBe("3.0.0"); // nothing better
    const struts = vuln("s:struts", [[{ introduced: "2.0.0" }, { fixed: "6.4.0" }], [{ introduced: "7.0.0" }, { fixed: "7.5.0" }]]);
    expect(fix(["6.1.2", "6.13.0", "7.5.0"], "6.1.2", struts)).toBe("6.13.0");
    const hazelcast = vuln("h:all", [[{ introduced: "0" }, { last_affected: "4.1.10" }], [{ introduced: "4.2" }, { last_affected: "4.2.8" }]]);
    expect(fix(["4.1.10", "4.2-BETA-1", "4.2", "4.2.8", "5.0-BETA-1"], "4.1.10", hazelcast)).toBeUndefined(); // a beta nobody calls fixed
    expect(fix(["5.0-BETA-1", "5.0-BETA-2"], "5.0-BETA-1", vuln("h:x", [[{ introduced: "0" }, { last_affected: "5.0-BETA-1" }]]))).toBe("5.0-BETA-2");
  });

  it("compares the versions an advisory lists as versions", () => {
    const v = { id: "GHSA-aaaa-aaaa-aaaa", summary: "Bug", affected: [{ package: { ecosystem: "Maven", name: "b:c" }, versions: ["1.81.0"] }] } as OsvVuln;
    expect(describeForDependency(v, dep("b:c", "1.81"), ["1.80", "1.81", "1.84"]).fixedVersions).toEqual(["1.84"]);
  });

  it("takes a newer release past the last affected one as the fix", () => {
    const v = vuln("a:b", [[{ introduced: "0" }, { last_affected: "1.6.1" }]]);
    expect(describeForDependency(v, dep("a:b", "1.6.1"), ["1.6.1"]).fixedVersions).toEqual([]);
    expect(describeForDependency(v, dep("a:b", "1.6.1"), ["1.6.1", "1.6.2"]).fixedVersions).toEqual(["1.6.2"]);
  });

  it("keeps an advisory in the index when its fix came out under another name", () => {
    const raw = (name: string, latest: string, first_patched_version: string, vulnerable_version_range: string): RawPackage => ({ name, latest_release_number: latest, advisories: [{ title: "Bug", severity: "HIGH", identifiers: ["GHSA-aaaa-aaaa-aaaa"], packages: [{ ecosystem: "maven", package_name: name, versions: [{ first_patched_version, vulnerable_version_range }] }] }] });
    expect(unpatchedAdvisories(raw("log4j:log4j", "1.2.17", "2.0", ">= 1.0.4, < 2.0"), "maven")).toHaveLength(1);
    expect(unpatchedAdvisories(raw("a:b", "2.0.Final", "2.0", "< 2.0"), "maven")).toHaveLength(0);
    expect(unpatchedAdvisories(raw("a:b", "2.21.0", "3.1.4", ">= 3.0.0, < 3.1.4"), "maven")).toHaveLength(0); // a line this name never had
  });

  /** Maven Central, OSV and ecosyste.ms for one package each. */
  const stub = (vulns: Record<string, OsvVuln[]>, central: Record<string, string[] | number>) =>
    vi.stubGlobal("fetch", async (url: string, init?: { body?: string }) => {
      const u = String(url);
      const all = Object.values(vulns).flat();
      if (u.includes("querybatch")) return new Response(JSON.stringify({ results: (JSON.parse(init!.body!) as { queries: { package: { name: string } }[] }).queries.map((q) => ({ vulns: (vulns[q.package.name] ?? []).map((v) => ({ id: v.id })) })) }));
      if (u.endsWith("/v1/query")) return new Response(JSON.stringify({ vulns: vulns[(JSON.parse(init!.body!) as { package: { name: string } }).package.name] ?? [] }));
      if (u.includes("osv.dev")) return new Response(JSON.stringify(all.find((v) => u.endsWith(v.id))));
      const name = Object.keys(central).find((n) => u.includes(`/${n.split(":")[0]!.replace(/\./g, "/")}/${n.split(":")[1]}/`) || u.includes(encodeURIComponent(n)));
      const list = name === undefined ? 404 : central[name]!;
      if (u.endsWith(".pom")) return new Response("", { status: u.includes("/1.2.3/") ? 200 : 404 });
      if (u.startsWith("https://repo1.maven.org/")) return typeof list === "number" ? new Response("", { status: list }) : new Response(`<metadata><versioning><versions>${list.map((v) => `<version>${v}</version>`).join("")}</versions><lastUpdated>20051124120000</lastUpdated></versioning></metadata>`);
      return new Response(JSON.stringify({ name, latest_release_number: "20040902.021138", latest_release_published_at: "2005-11-08T00:00:00Z", repo_metadata: { archived: false, pushed_at: "2010-01-01T00:00:00Z" } }));
    });

  it("reports one release that none of the advisories covers", async () => {
    const vulns = [
      vuln("x.one:core", [[{ introduced: "0" }, { fixed: "5.3.39" }], [{ introduced: "6.0.0" }, { fixed: "6.0.27" }]], "GHSA-1111-1111-1111"),
      vuln("x.one:core", [[{ introduced: "0" }, { fixed: "6.0.25" }]], "GHSA-2222-2222-2222"),
    ];
    stub({ "x.one:core": vulns }, { "x.one:core": ["5.3.35", "5.3.39", "6.0.25", "6.0.26", "6.0.27"] });
    const [f] = await analyzeDependencies([dep("x.one:core", "5.3.35")], { registryFile: offline.registryFile, indexFile: offline.indexFile });
    expect([f?.kind, f?.fixedIn]).toEqual(["upgrade-available", "6.0.27"]);
  });

  it("does not send anyone to a release with vulnerabilities of its own", async () => {
    const own = vuln("x.json:fast", [[{ introduced: "0" }, { fixed: "1.2.48" }]], "GHSA-1212-1212-1212");
    const later = vuln("x.json:fast", [[{ introduced: "1.2.25" }, { fixed: "1.2.83" }]], "GHSA-3434-3434-3434"); // says nothing about 1.2.24
    vi.stubGlobal("fetch", async (url: string, init?: { body?: string }) => {
      const u = String(url);
      if (u.includes("querybatch")) return new Response(JSON.stringify({ results: [{ vulns: [{ id: own.id }] }] }));
      if (u.endsWith("/v1/query")) return new Response(JSON.stringify({ vulns: [own, later] }));
      if (u.endsWith(own.id)) return new Response(JSON.stringify(own));
      if (u.endsWith("maven-metadata.xml")) return new Response(["1.2.24", "1.2.48", "1.2.83", "2.0.0"].map((v) => `<version>${v}</version>`).join(""));
      return new Response("", { status: 404 });
    });
    const [f] = await analyzeDependencies([dep("x.json:fast", "1.2.24")], { registryFile: offline.registryFile, indexFile: offline.indexFile });
    expect(f?.fixedIn).toBe("1.2.83");
  });

  it("says what an upgrade fixes next to an advisory without a fix", async () => {
    const all = [vuln("x.tow:core", [[{ introduced: "0" }]], "GHSA-5656-5656-5656"), { ...vuln("x.tow:core", [[{ introduced: "0" }, { fixed: "2.2" }]], "GHSA-7878-7878-7878"), database_specific: { severity: "CRITICAL" } }];
    stub({ "x.tow:core": all }, { "x.tow:core": ["2.1", "2.2", "2.3"] });
    const [f] = await analyzeDependencies([dep("x.tow:core", "2.1")], { registryFile: offline.registryFile, indexFile: offline.indexFile });
    expect([f?.kind, f?.severity, f?.fixedIn, f?.advisories.map((a) => a.id), f?.fixable?.map((a) => a.id)]).toEqual(["orphaned-vulnerable", "CRITICAL", "2.2", ["GHSA-5656-5656-5656"], ["GHSA-7878-7878-7878"]]);
    expect(f?.message).toMatch(/1 advisory\(ies\) with no fix anywhere.* 1 more is fixed upstream in 2\.2: upgrade for that one\./);
    const md = formatMarkdown({ dir: ".", scannedAt: "", lockfiles: ["gradle.lockfile"], dependencyCount: 1, findings: [f!], summary: summarize([f!]), warnings: [] });
    expect(md).toContain("; 1 more: upgrade to 2.2 |");
  });

  it("names the same release when the advisory without a fix is ignored", async () => {
    const all = [vuln("x.ign:core", [[{ introduced: "0" }]], "GHSA-1010-1010-1010"), vuln("x.ign:core", [[{ introduced: "0" }, { fixed: "2.2" }]], "GHSA-2020-2020-2020"), vuln("x.ign:core", [[{ introduced: "2.2" }, { fixed: "2.3" }]], "GHSA-3030-3030-3030")];
    stub({ "x.ign:core": all }, { "x.ign:core": ["2.1", "2.2", "2.3"] });
    const answer = fetch;
    // the third says nothing about 2.1
    vi.stubGlobal("fetch", async (url: string, init?: { body?: string }) => (String(url).includes("querybatch") ? new Response(JSON.stringify({ results: [{ vulns: all.slice(0, 2).map((v) => ({ id: v.id })) }] })) : answer(url, init)));
    const fixedIn = async (ignore: IgnoreRule[]) => (await analyzeDependencies([dep("x.ign:core", "2.1")], { registryFile: offline.registryFile, indexFile: offline.indexFile, ignore }))[0]?.fixedIn;
    expect([await fixedIn([]), await fixedIn([{ ecosystem: null, name: "x.ign:core", advisory: "GHSA-1010-1010-1010" }])]).toEqual(["2.3", "2.3"]);
  });

  it("does not count the advisory a patch fixes among the ones an upgrade fixes", async () => {
    stub({ ip: ["GHSA-2p57-rm9w-gvfp", "GHSA-4040-4040-4040"].map((id) => vuln("ip", [[{ introduced: "0" }, { fixed: "2.0.2" }]], id)) }, {});
    const [f] = await analyzeDependencies([{ ...dep("ip", "2.0.1"), ecosystem: "npm" }], { registryFile: offline.registryFile, indexFile: offline.indexFile, includeStaged: true });
    expect([f?.kind, f?.advisories.map((a) => a.id), f?.fixable?.map((a) => a.id)]).toEqual(["patch-available", ["GHSA-2p57-rm9w-gvfp"], ["GHSA-4040-4040-4040"]]);
    expect(f?.message).toMatch(/1 more is fixed upstream in 2\.0\.2/);
  });

  it("does not take a build stamp for the newest release", async () => {
    stub({ "x.two:dom": [vuln("x.two:dom", [[{ introduced: "0" }, { last_affected: "1.6.1" }]], "GHSA-3333-3333-3333")] }, { "x.two:dom": ["1.5", "1.6.1", "20040902.021138"], "x.json:json": ["20090211", "20231013"] });
    const [f] = await analyzeDependencies([dep("x.two:dom", "1.6.1")], { registryFile: offline.registryFile, indexFile: offline.indexFile });
    expect([f?.kind, f?.fixedIn]).toEqual(["orphaned-vulnerable", undefined]);
    expect((await getPackage("maven", "x.two:dom")).latest_release_number).toBe("1.6.1");
    expect((await getPackage("maven", "x.json:json")).latest_release_number).toBe("20231013"); // dates are all it has
  });

  it("finds a named fix that Maven Central has but does not list", async () => {
    stub({ "x.work:xwork": [vuln("x.work:xwork", [[{ introduced: "0" }, { fixed: "1.2.3" }], [{ introduced: "2.0" }, { fixed: "2.0.4" }]], "GHSA-6666-6666-6666")] }, { "x.work:xwork": ["1.2.2", "2.0.2", "2.0.3"] });
    const [f] = await analyzeDependencies([dep("x.work:xwork", "1.2.2")], { registryFile: offline.registryFile, indexFile: offline.indexFile });
    expect([f?.kind, f?.fixedIn]).toEqual(["upgrade-available", "1.2.3"]);
  });

  it("leaves out an entry no registry accepts, and still checks the others", async () => {
    stub({ "x.ok:a": [vuln("x.ok:a", [[{ introduced: "0" }, { fixed: "2.0" }]], "GHSA-7777-7777-7777")] }, { "x.ok:a": ["1.0", "2.0"] });
    const warnings: string[] = [];
    const bad = [dep(`a:${"b".repeat(1500)}`, "1"), dep("x.ok:a", `1.0${"-".repeat(20_000)}1`), dep("x.ok:a", "1.0-`|LOW|"), dep("x.ok:a", "1.0\u001b[2J"), dep("x.ok:a", "1\ud800")];
    const found = await analyzeDependencies([...bad, { ...dep("x.ok:a", "1.0"), via: ["ok", "a|b"] }], { registryFile: offline.registryFile, indexFile: offline.indexFile }, warnings);
    expect(found.map((f) => [f.dependency.version, f.fixedIn, f.dependency.via])).toEqual([["1.0", "2.0", ["ok"]]]);
    expect(warnings.join(" ")).toMatch(/^5 package\(s\) have a name or version that no registry accepts/);
    const text = formatText({ dir: ".", scannedAt: "", lockfiles: [], dependencyCount: 1, findings: found, summary: {} as never, warnings });
    expect(text).toMatch(/\n +fixed upstream in 2\.0\./); // the name is in the heading already
  });

  it("does not take a sign-in page for the answer that a package is not there", async () => {
    stub({ "x.proxy:a": [vuln("x.proxy:a", [[{ introduced: "0" }, { fixed: "2.0" }]], "GHSA-8888-8888-8888")] }, { "x.proxy:a": [] });
    const warnings: string[] = [];
    await analyzeDependencies([dep("x.proxy:a", "1.0")], { registryFile: offline.registryFile, indexFile: offline.indexFile }, warnings);
    expect(warnings.join(" ")).toMatch(/Maven Central did not answer for 1 package/);
  });

  it("falls back to the advisory's own fix, and says so, when Maven Central is down", async () => {
    const v = (name: string, id: string) => vuln(name, [[{ introduced: "0" }, { fixed: "2.0" }]], id);
    stub({ "x.down:a": [v("x.down:a", "GHSA-4444-4444-4444")], "x.google:b": [v("x.google:b", "GHSA-5555-5555-5555")] }, { "x.down:a": 403 });
    const warnings: string[] = [];
    const found = await analyzeDependencies([dep("x.down:a", "1.0"), dep("x.google:b", "1.0")], { registryFile: offline.registryFile, indexFile: offline.indexFile }, warnings);
    expect(found.map((f) => f.fixedIn)).toEqual(["2.0", "2.0"]);
    expect(warnings.join(" ")).toMatch(/Maven Central did not answer for 1 package/); // the other one is simply not there
  });
});

describe("check for Java packages", () => {
  it("leaves Maven Central alone after five failures in a row", async () => {
    let asked = 0;
    vi.stubGlobal("fetch", async () => (asked++, new Response("", { status: 403 })));
    for (let i = 0; i < 9; i++) await expect(mavenReleases(`x.dead:p${i}`)).rejects.toThrow();
    expect(asked).toBeLessThanOrEqual(5);
    vi.useFakeTimers({ now: Date.now() + 61_000 });
    vi.stubGlobal("fetch", async () => new Response("<version>1.0</version>"));
    expect((await mavenReleases("x.dead:p1"))?.versions).toEqual(["1.0"]);
    vi.useRealTimers();
  });

  it("reads group:artifact:version and explains a name that is not found", async () => {
    expect(parseSpec("log4j:log4j:1.2.17", "maven")).toEqual({ name: "log4j:log4j", version: "1.2.17" });
    expect(parseSpec("log4j:log4j@1.2.17", "maven")).toEqual({ name: "log4j:log4j", version: "1.2.17" });
    expect(parseSpec("log4j:log4j", "maven")).toEqual({ name: "log4j:log4j", version: undefined });
    expect(notFoundHint("maven", "log4j")).toMatch(/group:artifact/);
    expect(notFoundHint("maven", "Log4J:log4j", "log4j:log4j")).toMatch(/Did you mean log4j:log4j\?/);
    expect(notFoundHint("npm", "log4j")).toBe("");
    const asked: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => (asked.push(String(url)), new Response("<project/>", { status: String(url).includes("9.9") ? 404 : 200 })));
    expect(await versionExists("maven", "org.x:lib", "1.0")).toBe(true);
    expect(await versionExists("maven", "org.x:lib", "9.9")).toBe(false);
    expect(asked[0]).toBe("https://repo1.maven.org/maven2/org/x/lib/1.0/lib-1.0.pom");
  });
});
