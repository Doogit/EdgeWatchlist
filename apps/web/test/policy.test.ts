// U6.1 expected behaviour: no analytics or telemetry package (CLAUDE.md rule 3, D-68), CVE text is
// rendered as text only (C23), and the bundle scanner finds a service role key or its name (C24).
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { dependencyClosure, findBannedInLock, findBannedPackages } from "../scripts/banned-packages.ts";
import { scanText } from "../scripts/scan-bundle.ts";

const webDir = fileURLToPath(new URL("..", import.meta.url));

test("apps/web package.json has no analytics or telemetry package", () => {
  const pkg = JSON.parse(readFileSync(join(webDir, "package.json"), "utf8"));
  assert.deepEqual(findBannedPackages(pkg), []);
});

test("the banned-package lint catches analytics and telemetry packages in any dependency field", () => {
  const pkg = {
    dependencies: { react: "18.3.1", "@vercel/analytics": "1.0.0" },
    devDependencies: { "posthog-js": "1.0.0", "@sentry/react": "8.0.0" },
    optionalDependencies: { "react-ga4": "2.0.0" },
    peerDependencies: { "mixpanel-browser": "2.0.0" },
  };
  assert.deepEqual(findBannedPackages(pkg).sort(), [
    "@sentry/react",
    "@vercel/analytics",
    "mixpanel-browser",
    "posthog-js",
    "react-ga4",
  ]);
  assert.deepEqual(findBannedPackages({ dependencies: { react: "18.3.1", "react-router": "7" } }), []);
});

test("the banned-package lint knows SDKs whose names do not say analytics", () => {
  const names = [
    "@microsoft/applicationinsights-web",
    "web-vitals",
    "@vercel/speed-insights",
    "@grafana/faro-web-sdk",
    "@elastic/apm-rum",
    "@highlight-run/react",
    "@honeybadger-io/js",
    "@statsig/js-client",
    "@growthbook/growthbook",
    "fathom-client",
    "@jonkoops/matomo-tracker-react",
    "@umami/node",
  ];
  const pkg = { dependencies: Object.fromEntries(names.map((n) => [n, "1.0.0"])) };
  assert.deepEqual(findBannedPackages(pkg).sort(), [...names].sort());
});

const lock = {
  packages: {
    "": { workspaces: ["apps/*", "packages/*"], devDependencies: { "posthog-js": "1" } },
    "apps/web": { dependencies: { react: "18", "@x/display": "*", ui: "1" } },
    "node_modules/@x/display": { resolved: "packages/display", link: true },
    "packages/display": { dependencies: { "@sentry/browser": "8" } },
    "node_modules/react": { dependencies: { "loose-envify": "1" } },
    "node_modules/loose-envify": {},
    "node_modules/ui": { dependencies: { helper: "1" } },
    "node_modules/ui/node_modules/helper": { dependencies: { "mixpanel-browser": "2" } },
    "node_modules/mixpanel-browser": {},
    "node_modules/@sentry/browser": {},
    "node_modules/posthog-js": {},
  },
};

test("the lock walk follows transitive, nested and workspace-linked deps, plus the root's direct deps", () => {
  assert.deepEqual(findBannedInLock(lock, "apps/web").sort(), ["@sentry/browser", "mixpanel-browser", "posthog-js"]);
});

test("the lock walk fails closed on a workspace the lock does not have", () => {
  assert.throws(() => findBannedInLock(lock, "apps/nope"), /apps\/nope/);
});

test("no package in apps/web's resolved dependency closure is analytics or telemetry", () => {
  const real = JSON.parse(readFileSync(join(webDir, "..", "..", "package-lock.json"), "utf8"));
  assert.deepEqual(findBannedInLock(real, "apps/web"), []);
  const seen = dependencyClosure(real, "apps/web");
  for (const key of ["node_modules/react", "node_modules/react-dom", "node_modules/react-router", "node_modules/vite"]) {
    assert.ok(seen.has(key), `closure includes ${key}`);
  }
});

// D-40, 2026-12-07: React Router 7, because the 6.x advisories are fixed only in 7.
test("react-router resolves to major 7", () => {
  const real = JSON.parse(readFileSync(join(webDir, "..", "..", "package-lock.json"), "utf8"));
  assert.match(real.packages["apps/web"]?.dependencies?.["react-router"] ?? "", /^7\./);
  assert.match(real.packages["node_modules/react-router"]?.version ?? "", /^7\./);
  assert.equal(real.packages["apps/web/node_modules/react-router"], undefined, "no nested react-router copy");
});

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? sourceFiles(p) : /\.(tsx?|jsx?)$/.test(name) ? [p] : [];
  });
}

test("no source file renders raw HTML or evaluates strings", () => {
  const files = sourceFiles(join(webDir, "src"));
  assert.ok(files.length > 0, "src has source files");
  for (const f of files) {
    const text = readFileSync(f, "utf8");
    assert.doesNotMatch(
      text,
      /dangerouslySetInnerHTML|\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write|srcDoc|createContextualFragment|parseFromString|\beval\(|new Function\(/,
      f,
    );
  }
});

const b64url = (s: string) => Buffer.from(s).toString("base64url");
const fakeJwt = (role: string) => `${b64url('{"alg":"HS256","typ":"JWT"}')}.${b64url(JSON.stringify({ iss: "supabase", role }))}.c2lnbmF0dXJl`;

test("the bundle scanner flags a service-role JWT, a secret key and the variable name", () => {
  assert.deepEqual(scanText(`const k="${fakeJwt("service_role")}"`), ["service_role JWT"]);
  assert.deepEqual(scanText('fetch(u,{headers:{apikey:"sb_secret_abcdefghijklmnopqrstuv"}})'), ["sb_secret_ key"]);
  assert.deepEqual(scanText("import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY"), ["SERVICE_ROLE name"]);
  assert.deepEqual(scanText("process.env.service_role"), ["SERVICE_ROLE name"]);
});

test("the bundle scanner passes clean code and an anon JWT", () => {
  assert.deepEqual(scanText(`const a="${fakeJwt("anon")}";console.log("ok")`), []);
  assert.deepEqual(scanText("export default function App(){return null}"), []);
});
