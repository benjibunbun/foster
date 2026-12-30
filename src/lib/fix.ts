import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import semver from "semver";
import { isAlias, isCollection, isMap, isScalar, parseDocument, Scalar, visit, type YAMLMap } from "yaml";
import { workspaceDirs, workspacePatterns } from "./guard.js";
import { detectLockfiles, readDependencies, type NodeManager } from "./lockfile.js";
import type { Finding } from "./types.js";

const DEP_FIELDS = ["dependencies", "devDependencies", "optionalDependencies"] as const;

export interface FixChange {
  package: string;
  /** Where the change goes: a dependency field, or the manager's override field. */
  field: string;
  /** Omitted for package.json, for compatibility with existing consumers. */
  file?: string;
  key: string;
  from?: string;
  to: string;
  applied: boolean;
  note?: string;
}

export interface FixResult {
  dir: string;
  manager: NodeManager | null;
  changes: FixChange[];
  skipped: { package: string; reason: string }[];
  written: boolean;
}

export interface FixOptions {
  dryRun?: boolean;
  /** Replace an existing, different override for the same package. */
  force?: boolean;
}

export function detectManager(dir: string): NodeManager | null {
  const locks = detectLockfiles(dir);
  for (const m of ["pnpm", "yarn", "npm"] as const) {
    if (locks.some((l) => l.manager === m)) return m;
  }
  return existsSync(join(dir, "package.json")) ? "npm" : null;
}

type Json = Record<string, unknown>;

interface OverrideContainer {
  field: string;
  file?: string;
  note?: string;
  get(key: string): unknown;
  set(key: string, value: string): void;
  stringify?(): string;
}

/** A file the person has to correct: shown as one message, not a stack trace. */
const badFile = (file: string, message: string) => Object.assign(new Error(`${file}: ${message}`), { code: "FOSTER_BAD_FILE" });

const PNPM_WORKSPACE = "pnpm-workspace.yaml";

/** Is this version or range certain to stay inside `range`? */
const within = (version: string | undefined, range: string) => version !== undefined && semver.validRange(version) !== null && semver.subset(version, range, { includePrerelease: true });

/**
 * pnpm's version (or range), from what the project asks for or what installed its node_modules: the first that
 * settles whether it is 11 or later. undefined when none does (devEngines ">=10" and nothing installed).
 */
function pnpmVersion(pkg: Json, dir: string): string | undefined {
  const engine = [(pkg.devEngines as Json | undefined)?.packageManager].flat().find((e) => (e as Json | undefined)?.name === "pnpm") as Json | undefined;
  let installed = "";
  try {
    installed = readFileSync(join(dir, "node_modules", ".modules.yaml"), "utf8");
  } catch {
    // not installed here
  }
  return [
    /^pnpm@([^+]+)/.exec(String(pkg.packageManager ?? ""))?.[1],
    engine && String(engine.version ?? ""),
    /\bpackageManager"?:\s*"?pnpm@([^\s"',+]+)/.exec(installed)?.[1],
  ].find((v) => within(v, PNPM_11) || within(v, "<11.0.0-0"));
}
const PNPM_11 = ">=11.0.0-0";

/**
 * Where the manager reads overrides. pnpm moved them: up to 10.5.0 only package.json counts; from 10.5.1
 * pnpm-workspace.yaml counts too, unless package.json has overrides or resolutions; from 11 only
 * pnpm-workspace.yaml does.
 */
function overrideContainers(pkg: Json, manager: NodeManager, dir: string): OverrideContainer[] {
  if (manager !== "pnpm") return [manifestOverrides(pkg, manager)];
  const version = pnpmVersion(pkg, dir);
  if (within(version, PNPM_11)) return [workspaceOverrides(dir, true)!];
  const workspace = within(version, "<10.5.1") ? null : workspaceOverrides(dir, false);
  const note = version === undefined ? `pnpm 11 and later read this only from overrides in ${PNPM_WORKSPACE}: add it there if you use one` : undefined;
  if (!workspace) return [{ ...manifestOverrides(pkg, manager), note }];
  const filled = (v: unknown) => typeof v === "object" && v !== null && Object.keys(v).length > 0;
  return filled((pkg.pnpm as Json | undefined)?.overrides) || filled(pkg.resolutions) ? [workspace, manifestOverrides(pkg, manager)] : [workspace];
}

/** The pnpm-workspace.yaml pnpm reads for dir, relative to it: its own, or that of the workspace it is a member of. */
function workspaceFile(dir: string): string {
  if (existsSync(join(dir, PNPM_WORKSPACE))) return PNPM_WORKSPACE;
  for (let up = dirname(dir), prev = dir; up !== prev; prev = up, up = dirname(up)) {
    if (!existsSync(join(up, PNPM_WORKSPACE))) continue;
    if (workspaceDirs(up, workspacePatterns(up, {})).some((d) => !relative(d, dir))) return relative(dir, join(up, PNPM_WORKSPACE)).replace(/\\/g, "/");
    break;
  }
  return PNPM_WORKSPACE;
}

/** The `overrides` of pnpm-workspace.yaml; null when it has none, unless `create` is set. */
function workspaceOverrides(dir: string, create: boolean): OverrideContainer | null {
  const file = create ? workspaceFile(dir) : PNPM_WORKSPACE;
  if (create || existsSync(join(dir, file))) {
    const raw = existsSync(join(dir, file)) ? readFileSync(join(dir, file), "utf8") : "";
    const original = raw.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n");
    const doc = parseDocument(original, { merge: true });
    if (doc.errors.length) throw badFile(file, doc.errors[0]!.message);
    // pnpm reads resolved YAML values, including aliases and merge keys.
    const configuration = () => {
      try {
        return doc.toJS({ mapAsMap: true });
      } catch (error) {
        throw badFile(file, error instanceof Error ? error.message : String(error));
      }
    };
    const config = configuration();
    if (create || (config instanceof Map && config.has("overrides"))) {
      if (config !== null && !(config instanceof Map)) throw badFile(file, "must be a mapping");
      const effectiveOverrides = (): Map<unknown, unknown> => {
        // an empty "overrides:" (every entry commented out) is null
        const values = configuration()?.get("overrides") ?? new Map();
        if (!(values instanceof Map)) throw badFile(file, "overrides must be a mapping");
        return values;
      };
      effectiveOverrides();
      const keyNode = (map: YAMLMap | undefined, key: string) => {
        const matches = map?.items.filter((pair) => {
          const node = isAlias(pair.key) ? pair.key.resolve(doc) : pair.key;
          return (isScalar(node) ? node.value : node) === key;
        }) ?? [];
        if (matches.length > 1) throw badFile(file, `duplicate override ${key}`);
        return matches[0]?.key ?? key;
      };
      const rootKey = keyNode(isMap(doc.contents) ? doc.contents : undefined, "overrides");
      const source = doc.get(rootKey, true);
      let overrides = isMap(source) ? source : undefined;
      let flowCollectionPadding = true;
      visit(doc, (_, node) => {
        if (isCollection(node) && node.flow && node.range) {
          flowCollectionPadding = /\s/.test(original[node.range[0] + 1] ?? "");
          return visit.BREAK;
        }
      });
      return {
        field: "overrides", file,
        get: (key) => {
          keyNode(overrides, key); // reject ambiguous explicit selectors before considering a replacement
          const values = effectiveOverrides();
          if (!values.has(key)) return undefined;
          const value = values.get(key);
          if (typeof value !== "string") throw badFile(file, `override ${key} must be a string`);
          return value;
        },
        set: (key, value) => {
          if (!overrides) {
            // Materialise inherited values locally, leaving defaults and their other consumers intact.
            overrides = doc.createNode(effectiveOverrides());
            if (isAlias(source) || isScalar(source)) {
              overrides.comment = source.comment;
              overrides.commentBefore = source.commentBefore;
              overrides.spaceBefore = source.spaceBefore;
            }
            doc.set(rootKey, overrides);
          }
          const selectedKey = keyNode(overrides, key);
          const node = overrides.get(selectedKey, true);
          // Editing an anchor also changes its aliases, possibly outside overrides.
          visit(doc, (_, alias) => {
            if (isAlias(alias) && (alias.resolve(doc) === overrides || (node && alias.resolve(doc) === node))) {
              throw badFile(file, `override ${key} uses a shared YAML anchor; edit it manually`);
            }
          });
          if (isAlias(node)) {
            const replacement = new Scalar(value);
            replacement.comment = node.comment;
            replacement.commentBefore = node.commentBefore;
            replacement.spaceBefore = node.spaceBefore;
            overrides.set(selectedKey, replacement);
          } else overrides.set(selectedKey, value);
        },
        stringify: () => {
          const indent = original.match(/^( +)\S/m)?.[1]?.length ?? 2;
          let out = doc.toString({ indent, indentSeq: !/^- /m.test(original), lineWidth: 0, flowCollectionPadding });
          if (original && !original.endsWith("\n")) out = out.replace(/\n$/, "");
          if (raw.includes("\r\n")) out = out.replace(/\n/g, "\r\n");
          return (raw.startsWith("\uFEFF") ? "\uFEFF" : "") + out;
        },
      };
    }
  }

  return null;
}

function manifestOverrides(pkg: Json, manager: NodeManager): OverrideContainer {
  const parent = () => (manager === "pnpm" ? ((pkg.pnpm ??= {}) as Json) : pkg);
  const name = manager === "yarn" ? "resolutions" : "overrides";
  const current = () => ((manager === "pnpm" ? (pkg.pnpm as Json | undefined) : pkg)?.[name] ?? {}) as Json;
  return {
    field: manager === "pnpm" ? "pnpm.overrides" : name,
    get: (key) => current()[key],
    set: (key, value) => {
      const obj = (parent()[name] ??= {}) as Json;
      const existing = obj[key];
      if (typeof existing === "object" && existing !== null) {
        // npm nested override: keep the child overrides, replace only the package itself.
        (existing as Json)["."] = value;
      } else obj[key] = value;
    },
  };
}

/**
 * Point every dependency that has a released drop-in patch (Foster or another provider) at the patched package, using an npm alias
 * ("npm:@foster-oss/ip@2.0.1-foster.1"). Code keeps importing the original name; only the bytes change.
 * Direct dependencies are rewritten in place (npm rejects overrides that conflict with direct deps);
 * transitive ones get an override/resolution entry.
 */
export function applyFixes(dirInput: string, findings: Finding[], opts: FixOptions = {}): FixResult {
  const dir = resolve(dirInput);
  const manager = detectManager(dir);
  const result: FixResult = { dir, manager, changes: [], skipped: [], written: false };
  const patchable = findings.filter((f) => f.kind === "patch-available" && f.patch);

  for (const f of patchable) {
    if (f.dependency.ecosystem !== "npm") {
      result.skipped.push({
        package: `${f.dependency.name}@${f.dependency.version}`,
        reason: "automatic fixes are npm-only for now; see the patch folder for manual pip/uv instructions",
      });
    }
  }
  const npmPatchable = patchable.filter((f) => f.dependency.ecosystem === "npm");
  if (npmPatchable.length === 0) return result;
  if (!manager) {
    result.skipped.push({ package: "*", reason: "no package.json found" });
    return result;
  }

  const pkgPath = join(dir, "package.json");
  const raw = readFileSync(pkgPath, "utf8");
  const hasBom = raw.charCodeAt(0) === 0xfeff;
  const original = hasBom ? raw.slice(1) : raw;
  let pkg: Json;
  try {
    pkg = JSON.parse(original) as Json;
  } catch (err) {
    throw badFile("package.json", (err as Error).message);
  }

  // Every installed version of every npm package, so an override never reaches a copy that is not affected.
  const installed = new Map<string, Set<string>>();
  for (const lock of detectLockfiles(dir).filter((l) => l.ecosystem === "npm")) {
    for (const d of readDependencies(dir, lock)) {
      const set = installed.get(d.name) ?? new Set<string>();
      set.add(d.version);
      installed.set(d.name, set);
    }
  }

  const byName = new Map<string, Finding[]>();
  for (const f of npmPatchable) {
    const list = byName.get(f.dependency.name) ?? [];
    list.push(f);
    byName.set(f.dependency.name, list);
  }

  // Resolve the override destination only if a transitive fix needs it. Direct fixes stay in package.json.
  let containers: OverrideContainer[] | undefined;

  for (const [name, group] of byName) {
    for (const f of group) {
      const version = f.dependency.version;
      const target = `npm:${f.patch!.replacement.name}@${f.patch!.replacement.version}`;

      // A direct dependency is rewritten only where its declared range is what installed this exact version;
      // a safe "ip": "^3.0.0" must never be pointed back at a 2.x patch.
      const directFields = DEP_FIELDS.filter((field) => {
        const spec = (pkg[field] as Record<string, string> | undefined)?.[name];
        return spec !== undefined && semver.validRange(spec) !== null && semver.satisfies(version, spec, { includePrerelease: true });
      });
      if (directFields.length > 0) {
        for (const field of directFields) {
          const deps = pkg[field] as Record<string, string>;
          const from = deps[name];
          if (from === target) continue;
          deps[name] = target;
          result.changes.push({ package: name, field, key: name, from, to: target, applied: true });
        }
        continue;
      }

      containers ??= overrideContainers(pkg, manager, dir);
      let key = `${name}@${version}`;
      if (manager === "yarn") {
        // Yarn resolutions cannot target one resolved version, so only override when every installed copy is affected.
        const all = installed.get(name) ?? new Set([version]);
        const affected = new Set(group.map((g) => g.dependency.version));
        if ([...all].some((v) => !affected.has(v))) {
          result.skipped.push({ package: `${name}@${version}`, reason: "yarn resolutions would also replace unaffected copies of this package; fix by hand" });
          continue;
        }
        key = name;
      }
      for (const overrides of containers) {
        const { field, file, note } = overrides;
        const location = file ? { file } : {};
        const existing = overrides.get(key);
        const existingValue = typeof existing === "object" && existing !== null ? (existing as Record<string, string>)["."] : (existing as string | undefined);
        if (existingValue === target) continue;
        if (existing !== undefined && !opts.force) {
          result.changes.push({ package: name, field, ...location, key, from: existingValue ?? JSON.stringify(existing), to: target, applied: false, note: "existing override kept; rerun with --force to replace it" });
          continue;
        }
        overrides.set(key, target);
        result.changes.push({ package: name, field, ...location, key, from: existingValue, to: target, applied: true, ...(note ? { note } : {}) });
      }
      if (manager === "yarn") break; // one name-level resolution covers every copy
    }
  }

  const files = new Set(result.changes.filter((c) => c.applied).map((c) => c.file ?? "package.json"));
  if (files.size && !opts.dryRun) {
    // Serialise every changed document before writing, so a YAML error cannot leave a partial fix.
    const writes = [...files].map((file) => [
      join(dir, file),
      file === "package.json" ? (hasBom ? "﻿" : "") + stringifyLike(original, pkg) : containers!.find((c) => c.file === file)!.stringify!(),
    ] as const);
    for (const [path, content] of writes) writeFileSync(path, content);
    result.written = true;
  }
  return result;
}

/** Re-serialise JSON keeping the original indentation and trailing newline. */
export function stringifyLike(original: string, value: unknown): string {
  const indentMatch = original.match(/^[ \t]+(?=")/m);
  const indent = indentMatch ? indentMatch[0] : "  ";
  const eol = original.includes("\r\n") ? "\r\n" : "\n";
  let out = JSON.stringify(value, null, indent);
  if (eol === "\r\n") out = out.replace(/\n/g, "\r\n");
  return original.endsWith("\n") ? out + eol : out;
}

export function installCommand(manager: NodeManager | null): string {
  switch (manager) {
    case "pnpm":
      return "pnpm install";
    case "yarn":
      return "yarn install";
    default:
      return "npm install";
  }
}
