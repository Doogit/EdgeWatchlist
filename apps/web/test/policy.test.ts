// U6.1 expected behaviour: no analytics or telemetry package (CLAUDE.md rule 3, D-68), CVE text is
// rendered as text only (C23), and the bundle scanner finds a service role key or its name (C24).
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { findBannedPackages } from "../scripts/banned-packages.ts";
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
  assert.deepEqual(findBannedPackages({ dependencies: { react: "18.3.1", "react-router-dom": "6" } }), []);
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
    assert.doesNotMatch(text, /dangerouslySetInnerHTML|\.innerHTML|\.outerHTML|insertAdjacentHTML|\beval\(|new Function\(/, f);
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
