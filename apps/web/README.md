# Web page

The in-browser checker and coverage page, served as static files on Netlify. From the repository root: `npm run build -w apps/web` builds `dist/` and runs the build gates below; `npm test -w apps/web` runs the unit tests, then the build; `npm run test:e2e -w apps/web` runs the Playwright tests.

The build prerenders the coverage page from the live published `index.json` and catalog at `https://edgewatchlist.com/data/`, so it needs the network; any fetch or check failure fails the build. With `COVERAGE_SAMPLE=1` it uses the test fixtures instead and the page says "Sample data"; CI builds this way so it never reaches the live site, and Netlify refuses it.

## Dependencies

Everything in the built bundle runs in the browser of a user who has typed their device list into the page, so every runtime dependency can read that inventory. The page's CSP stops fetches to other hosts, but not a top-level navigation, so a compromised dependency could still send inventory out in a URL.

Production dependencies (`dependencies` in `package.json`, all bundled):

| Package | Version | Why | Pulls in |
|---|---|---|---|
| `react` | 18.3.1 | UI (D-40) | `loose-envify`, `js-tokens` (build-time only, not bundled) |
| `react-dom` | 18.3.1 | UI rendering; `react-dom/server` runs only in the build-time coverage prerender, not in the bundle | `scheduler` (bundled); `loose-envify` (build-time only) |
| `react-router` | 7.18.7 | Routes; major 7 because the 6.x advisories are fixed only in 7 (D-40) | `cookie`, `set-cookie-parser` (server code paths; not in today's bundle) |

The app also bundles code from this repository by relative path: `packages/matcher`, `packages/display` and `packages/cli/src/eol.ts`. These have no runtime dependencies.

Build gates that run on every build:
- `scripts/scan-bundle-cli.ts`: no service role key, secret key or `SERVICE_ROLE` name in `dist/` (C24).
- `scripts/nav-sinks-cli.ts`: the count of navigation sinks in `.js`, `.mjs` and `.cjs` files in `dist/` (every mention of `location`, `open`, `navigation`, `setAttribute`, `attributes`, `.click` and `.submit`, every quoted `"href"`, location writes and calls, writes to a link's URL or any URL part and to form targets, `href` and URL-part object keys and computed object keys, URL attributes and attribute nodes, dispatched events, HTML writes and parsers, history calls, meta refresh, and computed access to these) equals the reviewed list `ALLOWED` in `scripts/nav-sinks.ts`. It is a tripwire for new or changed sinks, not a proof: an obfuscated sink can evade a text scan, and a write whose property name is held in a variable outside an object literal (`a[k]=u`, `Reflect.set(a,k,u)`, `Object.defineProperty(a,k,…)`) or a shorthand URL-part key other than `href` (`{search}`) is not counted. The e2e route guard (`e2e/guard.ts`) checks the navigations the page really makes.
- `test/policy.test.ts`: no analytics or telemetry package anywhere in the resolved dependency tree (rule 3, D-68).

Review rule for adding or upgrading a production dependency:
1. Prefer no new dependency. A new one needs a reason a few lines of our own code cannot meet.
2. The PR names the package, its version, its licence, what it pulls in, and why, and adds a row to the table above. A version bump updates the row.
3. Pin an exact version in `package.json`. No install scripts in the new tree.
4. Run `npm run build -w apps/web`. If `nav-sinks` fails, read every new or moved sink it prints, say in the PR what each one does and where its URL comes from, and only then update `ALLOWED` with a comment. A sink whose URL can come from inventory is not accepted; a sink that points to another host is accepted only as a user-clicked link whose URL comes from published data or a validated CVE ID.
5. The independent review checks the same list.

`devDependencies` (build and test tools such as Vite and Playwright) are not bundled and follow the normal review.

## Deploy previews

Netlify builds a deploy preview for each pull request. Fork pull requests run outside the project's trust, so their previews must not build without approval; the site setting belongs to the maintainer.
