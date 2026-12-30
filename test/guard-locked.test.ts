import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";
import { guardCommand } from "../src/lib/guard.js";
import { fetchJson } from "../src/lib/http.js";
import { readDependencies } from "../src/lib/lockfile.js";
import { lockfileMalware } from "../src/lib/osv.js";
import { formatMarkdown } from "../src/lib/report.js";
import { readSbom } from "../src/lib/sbom.js";
import { scanProject } from "../src/lib/scan.js";
import { lookAlike } from "../src/lib/typosquat.js";

const BAD = "https://registry.npmjs.org/chalk/-/chalk-5.6.1.tgz";
const project = (files: Record<string, string | Buffer>) => {
  const dir = mkdtempSync(join(tmpdir(), "foster-locked-"));
  for (const [f, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, f)), { recursive: true });
    writeFileSync(join(dir, f), text);
  }
  return dir;
};
const npm = (packages: Record<string, unknown>) => ({ "package.json": "{}", "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...packages } }) });
const yarn = (text: string) => ({ "package.json": "{}", "yarn.lock": text });
const berry = (entry: string) => yarn(`__metadata:\n  version: 8\n\n${entry}`);
const pnpm = (text: string) => ({ "package.json": "{}", "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\npackages:\n\n${text}` });
const bun = (entry: string) => ({ "package.json": "{}", "bun.lock": `{ "lockfileVersion": 1, "packages": { ${entry}, } }` });
const conflict = (ours: string, theirs: string) => `<<<<<<< HEAD\n${ours}\n=======\n${theirs}\n>>>>>>> feature\n`;
const MS = "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz";
/** A project that depends on chalk, with the malicious release in its lockfile. */
const malicious = (packages: Record<string, unknown> = {}, manifest = {}) => ({
  "package.json": JSON.stringify({ dependencies: { chalk: "^5.3.0", ora: "^8" }, ...manifest }),
  "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { chalk: "^5.3.0", ora: "^8" } }, "node_modules/chalk": { version: "5.6.1" }, "node_modules/ora": { version: "8.2.0", dependencies: { chalk: "^5.3.0" } }, ...packages } }),
});
const U = "ultralytics==8.3.41";
const requirements = (text: string | Buffer, more = {}) => ({ "requirements.txt": text, ...more });

/** chalk 5.6.1 and ultralytics 8.3.41 are malware here; everything else is fine and needs no network. */
const verdict = async (cwd: string, command: string) => {
  const known = (d: { name: string; version: string }) => ["chalk@5.6.1", "ultralytics@8.3.41"].includes(`${d.name}@${d.version}`);
  const check = async (ecosystem: string, name: string, version?: string) => ({ ecosystem, name, version, record: null, findings: [], notFound: false });
  return guardCommand(command, check as never, async () => true, {
    cwd,
    malware: async () => [],
    installRisk: async () => null,
    resolveRange: async () => undefined,
    lockfileMalware: async (deps) => deps.filter(known).map((dependency) => ({ dependency, report: { id: "MAL-1", url: "u", title: "Malicious code", wholePackage: false } })),
  });
};

describe("what a lockfile really installs", () => {
  it.each<[string, Record<string, string | Buffer>, string, "allow" | "ask" | "deny"]>([
    ["a healthy package-lock.json", npm({ "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz" } }), "npm ci", "allow"],
    ["another version behind the address", npm({ "node_modules/chalk": { version: "5.3.0", resolved: BAD } }), "npm ci", "deny"],
    ["another package behind the address", npm({ "node_modules/lodash": { version: "4.17.21", resolved: BAD } }), "npm ci", "deny"],
    ["an address with escapes", npm({ "node_modules/chalk": { version: "5.3.0", resolved: "https://registry.npmjs.org//%63halk/%2d/chalk-5.6.1.tgz?x" } }), "npm ci", "deny"],
    ["no version", npm({ "node_modules/chalk": { resolved: BAD } }), "npm ci", "deny"],
    ["a version with =", npm({ "node_modules/chalk": { version: "=5.6.1" } }), "npm ci", "deny"],
    ["a range as version", npm({ "node_modules/chalk": { version: "^5.6.0" } }), "npm ci", "ask"],
    ["a folder with a slash at the end", npm({ "node_modules/chalk/": { version: "5.6.1" } }), "npm ci", "deny"],
    ["an entry that is null", npm({ "node_modules/x": null }), "npm ci", "ask"],
    ["merge conflict markers", { "package.json": "{}", "package-lock.json": `<<<<<<< HEAD\n${npm({})["package-lock.json"]}` }, "npm ci", "ask"],
    ["lockfile version 1", { "package.json": "{}", "package-lock.json": JSON.stringify({ lockfileVersion: 1, dependencies: { chalk: { version: "5.3.0", resolved: BAD } } }) }, "npm ci", "deny"],
    ["yarn 1", yarn(`chalk@^5:\n  version "5.3.0"\n  resolved "${BAD}#x"\n`), "yarn install --frozen-lockfile", "deny"],
    ["yarn 1 with quoted keys", yarn(`chalk@^5:\n  "version" "5.6.1"\n`), "yarn install", "ask"],
    ["yarn berry, another resolution", berry(`"chalk@npm:^5":\n  version: 5.3.0\n  resolution: "chalk@npm:5.6.1"\n`), "yarn install", "deny"],
    ["yarn berry, another address", berry(`"chalk@npm:^5":\n  version: 5.3.0\n  resolution: "chalk@npm:5.3.0::__archiveUrl=${encodeURIComponent(BAD)}"\n`), "yarn install", "deny"],
    ["yarn berry, another host", berry(`"chalk@npm:^5":\n  version: 5.3.0\n  resolution: "chalk@npm:5.3.0::__archiveUrl=https%3A%2F%2Fevil.example%2Fchalk-5.3.0.tgz"\n`), "yarn install", "ask"],
    ["yarn berry, a linked folder", berry(`"$repo-utils@link:../repo-utils::locator=x":\n  version: 0.0.0-use.local\n  resolution: "$repo-utils@link:../repo-utils::locator=x"\n  languageName: node\n`), "yarn install", "allow"],
    ["pnpm", pnpm(`  chalk@5.3.0:\n    resolution: {integrity: sha512-x, tarball: ${BAD}}\n`), "pnpm install", "deny"],
    ["pnpm with conflict markers", pnpm(`<<<<<<< HEAD\n  chalk@5.6.1:\n    resolution: {integrity: sha512-x}\n=======\n>>>>>>> x\n`), "pnpm install", "ask"],
    ["pnpm, a folder of the project", pnpm("  '@x/app@file:packages/app':\n    resolution: {directory: packages/app, type: directory}\n"), "pnpm install", "allow"],
    ["bun", bun(`"chalk": ["chalk@5.3.0", "${BAD}", {}, "sha512-x"]`), "bun install", "deny"],
    ["bun, an address as version", bun(`"chalk": ["chalk@${BAD}", {}, "sha512-x"]`), "bun install", "deny"],
    ["uv, a table written another way", { "pyproject.toml": "[project]\nname='t'\n", "uv.lock": "[[package]]\nname = 'ultralytics'\nversion = '8.3.41'\n" }, "uv sync", "ask"],
    ["requirements", requirements(`six==1.17.0 ; python_version > '3' \\\n    --hash=sha256:aa\n--index-url https://pypi.org/simple\n./lib\n`), "pip install -r requirements.txt", "allow"],
    ["requirements in UTF-16", requirements(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`\r\n${U}\r\n`, "utf16le")])), "pip install -r requirements.txt", "deny"],
    ["a requirement over two lines", requirements("ultralytics \\\n  ==8.3.41\n"), "pip install -r requirements.txt", "deny"],
    ["a comment that ends in a backslash", requirements(`# note \\\n${U}\n`), "pip install -r requirements.txt", "deny"],
    ["a version in parentheses", requirements("ultralytics (==8.3.41)\n"), "pip install -r requirements.txt", "deny"],
    ["a version from the environment", requirements("ultralytics==${HOME}\n"), "pip install -r requirements.txt", "ask"],
    ["a nested file after another option", requirements("--pre -r more.txt\n", { "more.txt": U }), "pip install -r requirements.txt", "deny"],
    ["a nested file in quotes", requirements('-r "more.txt"\n', { "more.txt": U }), "pip install -r requirements.txt", "deny"],
    ["a nested file that is not there", requirements("-r more.txt\n"), "pip install -r requirements.txt", "ask"],
    ["a shortened option", requirements("--requirem more.txt\n", { "more.txt": U }), "pip install -r requirements.txt", "ask"],
    ["a constraints file", requirements("-c more.txt\nultralytics\n", { "more.txt": U }), "pip install -r requirements.txt", "deny"],
    ["a constraints file on the command line", { "c.txt": U }, "pip install ultralytics --constraint=c.txt", "deny"],
    ["a constraints file for uv", { "c.txt": U }, "uv pip install -c c.txt ultralytics", "deny"],
    ["an overrides file for uv", { "o.txt": U }, "uv pip install --overrides o.txt ultralytics", "deny"],
    ["a constraints file for uvx", { "c.txt": U }, "uvx --constraints c.txt ultralytics", "deny"],
    ["an option of the tool that uvx runs", { "c.txt": U }, "uvx ruff check -c c.txt", "allow"],
    ["a constraints file from the environment", { "c.txt": U }, "PIP_CONSTRAINT=c.txt pip install ultralytics", "deny"],
    ["the version in the entry, another one in its address", npm({ "node_modules/chalk": { version: "5.6.1", resolved: BAD.replace("5.6.1", "5.3.0") } }), "npm ci", "deny"],
    ["a backslash in the folder", npm({ "node_modules\\chalk": { version: "5.6.1" } }), "npm ci", "deny"],
    ["folders 2,000 deep", npm({ ["node_modules/a/".repeat(2000) + "node_modules/x"]: { version: "1.0.0" } }), "npm ci", "ask"],
    ["a dependency on a registry address, under another name", { "package.json": JSON.stringify({ dependencies: { other: BAD.replaceAll("chalk", "ms").replace("5.6.1", "2.0.0") } }), "yarn.lock": `"other@https://registry.npmjs.org/ms/-/ms-2.0.0.tgz":\n  version "2.0.0"\n  resolved "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz#x"\n` }, "yarn install", "allow"],
    ["an empty package-lock.json", { "package.json": "{}", "package-lock.json": "\n" }, "npm install", "allow"],
    ["yarn berry, a folder with a space in its name", berry(`"ln@portal:../my lib::locator=x":\n  version: 0.0.0-use.local\n  resolution: "ln@portal:../my lib::locator=x"\n`), "yarn install", "allow"],
    ["yarn berry, a space in a registry version", berry(`"chalk@npm:^5":\n  version: 5.3.0\n  resolution: "chalk@npm: 5.6.1"\n`), "yarn install", "ask"],
    ["yarn, everything on one line", berry(`"chalk@npm:^5": {version: 5.6.1, resolution: "chalk@npm:5.6.1"}\n`), "yarn install", "ask"],
    ["yarn, old line ends", yarn(`# a comment\rchalk@^5:\r  version "5.6.1"\r`), "yarn install", "deny"],
    ["bun, a workspace", bun('"w": ["w@workspace:packages/w"]'), "bun install", "allow"],
    ["uv, a dependency group named package", { "pyproject.toml": "[project]\nname='t'\n", "uv.lock": 'version = 1\n\n[[package]]\nname = "t"\nversion = "0"\nsource = { virtual = "." }\n\n[package.dev-dependencies]\npackage = [\n    { name = "six" },\n]\n' }, "uv sync", "allow"],
    ["local projects that depend on each other", { "requirements.txt": "./core\n./api\n", "core/pyproject.toml": "[project]\nname = 'Acme_Core'\n", "api/pyproject.toml": "[project]\nname = 'acme-api'\ndependencies = ['acme-core']\n" }, "pip install -r requirements.txt", "allow"],
    ["requirements in a named encoding", requirements(Buffer.from(`# coding: latin-1\nsix==1.17.0 # \x85${U}\n`, "latin1")), "pip install -r requirements.txt", "deny"],
    ["requirements in an encoding that Foster does not know", requirements(`# coding: utf-7\n${U}\n`), "pip install -r requirements.txt", "ask"],
    ["a requirement with extras from a git repository", requirements("x[y] @ git+https://github.com/x/x\n"), "pip install -r requirements.txt", "ask"],
    ["a requirement from a folder of conda's build", requirements("six @ file:///croot/six_1/work\n"), "pip install -r requirements.txt", "allow"],
    ["options of pip that name no package", requirements("--no-require-hashes\n--only-final :all:\nsix==1.17.0\n"), "pip install -r requirements.txt", "allow"],
    ["a comma at the end of a range", requirements("requests>=2.0,\n"), "pip install -r requirements.txt", "allow"],
    ["requirements on another machine", {}, "pip install -r https://evil.example/r.txt", "ask"],
    ["yarn 1 with a conflict that yarn merges", yarn(`ms@^2:\n${conflict('  version "2.1.2"', '  version "2.1.3"')}`), "yarn install", "allow"],
    ["malware on the second side of a conflict", yarn(`chalk@^5:\n${conflict('  version "5.3.0"', '  version "5.6.1"')}`), "yarn install", "deny"],
    ["a conflict under a version both sides have", yarn(`ms@^2:\n  version "2.1.3"\n${conflict(`  resolved "${MS}#a"`, `  resolved "${MS}#b"`)}`), "yarn install", "allow"],
    ["a look-alike name in a constraints file", { "c.txt": "retryz==0.1.9\n" }, "pip install six -c c.txt", "allow"],
    ["the same file as constraints and as requirements", requirements("retryz==0.1.9\n", { "dev.txt": "-c requirements.txt\nsix\n" }), "pip install -r requirements.txt -r dev.txt", "ask"],
    ["the locked malware is replaced", malicious(), "npm install chalk@5.6.2", "allow"],
    ["the locked malware is replaced, by name", malicious(), "npm update chalk", "allow"],
    ["the locked malware is replaced in the lockfile only", { ...malicious(), "node_modules/x": "" }, "npm install chalk@5.6.2 --package-lock-only", "allow"],
    ["the locked malware stays, next to another version", malicious({ "node_modules/ora/node_modules/chalk": { version: "5.6.1" }, "node_modules/chalk": { version: "5.3.0" } }), "npm install chalk@5.6.2", "deny"],
    ["the locked malware stays, for a workspace", malicious({}, { workspaces: ["packages/*"] }), "npm install chalk@5.6.2", "deny"],
    ["the locked malware is installed before it is replaced", malicious(), "npm ci && npm install chalk@5.6.2", "deny"],
    ["the locked malware comes with another package first", malicious(), "npm install ms && npm install chalk@5.6.2", "deny"],
    ["the locked malware is not what a global install replaces", malicious(), "npm install -g chalk@5.6.2 && npm install ms", "deny"],
    ["the locked malware is installed before a command that only writes the lockfile", malicious(), "npm install ms && npm install chalk@5.6.2 --package-lock-only", "deny"],
    ["the locked malware is in the range that is asked for", malicious(), "npm install chalk@^5.5.0", "deny"],
    ["the locked malware is outside the range that is asked for", malicious(), "npm install chalk@^5.6.2", "allow"],
    ["the locked malware is not what an alias replaces", malicious(), "npm install x@npm:chalk@5.6.2", "deny"],
    ["the locked malware is not what a download under another name replaces", malicious(), "npm install x@https://registry.npmjs.org/chalk/-/chalk-5.6.2.tgz", "deny"],
    ["only the lockfile is written, in a fresh clone", malicious(), "npm install ms --package-lock-only", "allow"],
    ["uv sync, then the project itself", { "pyproject.toml": "[project]\nname='t'\n", "uv.lock": 'version = 1\n\n[[package]]\nname = "ultralytics"\nversion = "8.3.41"\nsource = { registry = "https://pypi.org/simple" }\n' }, "uv sync && uv pip install -e .", "deny"],
    ["a second install does not hide the first", { ...malicious(), "node_modules/x": "" }, "npm ci && npm install ms", "deny"],
  ])("%s", async (_, files, command, want) => {
    const r = await verdict(project(files), command);
    expect([r.decision, r.message]).toEqual([want, expect.anything()]);
  });

  it("checks the lockfile for `npm install x` only when nothing is installed yet", async () => {
    const dir = project(npm({ "node_modules/chalk": { version: "5.6.1" } }));
    expect((await verdict(dir, "npm install ms")).decision).toBe("deny");
    mkdirSync(join(dir, "node_modules"));
    expect((await verdict(dir, "npm install ms")).decision).toBe("allow");
  });

  it("asks about a lockfile with too many entries to check in time", async () => {
    const many = Object.fromEntries(Array.from({ length: 50_001 }, (_, i) => [`node_modules/p${i}`, { version: "1.0.0" }]));
    const r = await verdict(project(npm(many)), "npm ci");
    expect(r.decision).toBe("ask");
    expect(r.message).toMatch(/50001 packages/);
  });

  it("does not take Node itself for the npm package called node", () => {
    const dir = project(pnpm("  node@tool:26.15.1:\n    resolution: {type: variations}\n  node@runtime:24.0.0:\n    resolution: {type: variations}\n    version: 24.0.0\n"));
    expect(readDependencies(dir, { kind: "pnpm-lock", file: "pnpm-lock.yaml", ecosystem: "npm" } as never)).toEqual([]);
  });

  it("reads a git dependency of pnpm by its own version, and leaves the registry's alone", () => {
    const dir = project(pnpm("  ci-info@2.0.0:\n    resolution: {integrity: sha512-x}\n  ci-info@https://codeload.github.com/watson/ci-info/tar.gz/f43:\n    resolution: {tarball: https://codeload.github.com/watson/ci-info/tar.gz/f43}\n    version: 2.0.0\n  wa-sqlite@https://codeload.github.com/r/wa-sqlite/tar.gz/779:\n    resolution: {tarball: https://codeload.github.com/r/wa-sqlite/tar.gz/779}\n    version: 1.0.9\n"));
    const deps = readDependencies(dir, { kind: "pnpm-lock", file: "pnpm-lock.yaml", ecosystem: "npm" } as never);
    expect(deps.map((d) => [d.name, d.version, !!d.external])).toEqual([["ci-info", "2.0.0", false], ["wa-sqlite", "1.0.9", true]]);
  });
});

describe("files made to keep Foster busy", () => {
  it.each<[string, Record<string, string>, string]>([
    ["a long address", npm({ "node_modules/ms": { version: "2.1.3", resolved: `https://npmmirror.com/${"npmmirror.com/a".repeat(20_000)}` }, "node_modules/chalk": { version: "5.6.1" } }), "npm ci"],
    ["many backslashes", requirements(`six==1.17.0 # ${"\\".repeat(100_000)}x\\\n\n${U}\n`), "pip install -r requirements.txt"],
    ["many empty lines", { "pyproject.toml": "[project]\nname='t'\n", "uv.lock": `[[package]]\nname = "ultralytics"\nversion = "8.3.41"\n\n[[package]]\nname = "t"\nsource = { virtual = "." }\n${"\n".repeat(100_000)}` }, "uv sync"],
    ["a long range", requirements(`six>=1,${Array.from({ length: 40 }, (_, i) => `!=0.${i}`).join(",")},\n${U}\n`), "pip install -r requirements.txt"],
    ["a large pnpm lockfile", pnpm(Array.from({ length: 20_000 }, (_, i) => `  p${i}@1.0.0:\n    resolution: {integrity: sha512-x}\n`).join("") + "  chalk@5.6.1:\n    resolution: {integrity: sha512-x}\n"), "pnpm install"],
  ])("%s", async (_, files, command) => {
    const start = performance.now();
    expect((await verdict(project(files), command)).decision).toBe("deny");
    expect(performance.now() - start).toBeLessThan(8_000); // each took minutes
  }, 60_000);
});

describe("scan with a lockfile that cannot be read", () => {
  it("reads the others, and says which one is missing", async () => {
    const dir = project({ ...npm({ "node_modules/ms": { version: "2.1.3" } }), "yarn.lock": "chalk@^5: {version: 5.6.1}\n", "requirements.txt": "six==1.17.0\nrequests>=2\n" });
    const r = await scanProject(dir, { offline: true });
    expect(r.unreadable).toEqual(["yarn.lock"]);
    expect(r.dependencyCount).toBe(2);
    expect(r.warnings.join("\n")).toMatch(/yarn\.lock could not be read, so the packages in it were not checked[^]*1 package\(s\) in requirements\.txt have no exact version/);
    expect(formatMarkdown(r)).toMatch(/among 2 packages in the files that could be read\.\n/);
  });
});

describe("a service that answers with errors", () => {
  it("does not wait after the last try, nor keep the connection for a page nobody reads", async () => {
    const real = globalThis.fetch;
    let cancelled = 0;
    globalThis.fetch = (async () => new Response(new ReadableStream({ cancel: () => void cancelled++ }), { status: 503 })) as never;
    try {
      const start = performance.now();
      await expect(fetchJson("https://x.example", { retries: 0 })).rejects.toThrow("HTTP 503");
      expect(performance.now() - start).toBeLessThan(400);
      expect(cancelled).toBe(1);
    } finally {
      globalThis.fetch = real;
    }
  });
});

describe("advisories that cannot be fetched", () => {
  it("still reports known malware by its id, and says what is missing", async () => {
    const real = globalThis.fetch;
    globalThis.fetch = (async (url: string | URL) => (String(url).includes("querybatch") ? Response.json({ results: [{ vulns: [{ id: "MAL-2025-1" }, { id: "GHSA-aaaa-bbbb-cccc" }] }] }) : new Response("", { status: 404 }))) as typeof fetch;
    try {
      const lost = new Map<string, string>();
      const hits = await lockfileMalware([{ ecosystem: "npm", name: "foster-test-lost", version: "1.0.0", direct: true, source: "x" }], lost);
      expect(hits.map((h) => h.dependency.name)).toEqual(["foster-test-lost"]);
      expect([...lost.keys()]).toEqual(["GHSA-aaaa-bbbb-cccc"]);
    } finally {
      globalThis.fetch = real;
    }
  });
});

describe("SBOM", () => {
  it("reads UTF-16, leaves out the project itself, and counts a range as no version", () => {
    const purl = (id: string, p: string) => ({ SPDXID: id, externalRefs: [{ referenceType: "purl", referenceLocator: p }] });
    const text = JSON.stringify({
      spdxVersion: "SPDX-2.3",
      packages: [purl("app", "pkg:npm/app@1.0.0"), purl("a", "pkg:npm/a@1.0.0"), purl("b", "pkg:npm/b@%5E7.0.2"), purl("c", "pkg:npm/c@1.0.0")],
      relationships: [
        { spdxElementId: "DOC", relationshipType: "DESCRIBES", relatedSpdxElement: "app" },
        { spdxElementId: "a", relationshipType: "RUNTIME_DEPENDENCY_OF", relatedSpdxElement: "app" },
        { spdxElementId: "c", relationshipType: "DEPENDENCY_OF", relatedSpdxElement: "a" },
      ],
    });
    const dir = project({ "s.json": Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]) });
    const sbom = readSbom(join(dir, "s.json"));
    expect(sbom.dependencies.map((d) => [d.name, d.direct])).toEqual([["a", true], ["c", false]]);
    expect(sbom.unversioned).toEqual({ npm: 1 });
  });
});

describe("look-alikes", () => {
  it("skips only names that are too far away", () => {
    for (const [name, popular] of [["loadsh", "lodash"], ["expres", "express"], ["raect-dom", "react-dom"], ["webpakc", "webpack"]] as const) expect(lookAlike("npm", name)?.name).toBe(popular);
  });
});
