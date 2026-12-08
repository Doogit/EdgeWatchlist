// Lint: no analytics or telemetry package in the web app or anything it pulls in
// (CLAUDE.md rule 3, D-68).
const BANNED = [
  /analytics/i,
  /^react-ga/i,
  /gtag/i,
  /^@sentry\//,
  /^posthog/i,
  /^mixpanel/i,
  /^@segment\//,
  /^amplitude|^@amplitude\//i,
  /plausible/i,
  /^@datadog\//,
  /^@newrelic\//,
  /^logrocket/i,
  /^@fullstory\//,
  /^hotjar|^@hotjar\//i,
  /^@bugsnag\//,
  /^rollbar/i,
  /^@opentelemetry\//,
  /applicationinsights/i,
  /^web-vitals$/,
  /speed-insights/i,
  /^@grafana\/faro/,
  /^@elastic\/apm/,
  /^@highlight-run\//,
  /^@honeybadger-io\//,
  /^@statsig\/|^statsig/,
  /^@growthbook\/|^growthbook/,
  /^fathom/,
  /matomo/i,
  /umami/i,
];

const FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

type Entry = Record<string, unknown> & { link?: boolean; resolved?: string };
type Lock = { packages: Record<string, Entry> };

const isBanned = (name: string) => BANNED.some((re) => re.test(name));

function depNames(entry: Entry): string[] {
  return FIELDS.flatMap((f) => Object.keys((entry[f] as Record<string, string> | undefined) ?? {}));
}

export function findBannedPackages(pkg: Record<string, unknown>): string[] {
  return depNames(pkg).filter(isBanned);
}

// Node's lookup: from `from`, try from/node_modules/name, then each parent's, then the root's.
function resolve(lock: Lock, from: string, name: string): string | undefined {
  let base = from;
  for (;;) {
    const key = base ? `${base}/node_modules/${name}` : `node_modules/${name}`;
    if (lock.packages[key]) return key;
    if (!base) return undefined;
    const i = base.lastIndexOf("/node_modules/");
    base = i >= 0 ? base.slice(0, i) : "";
  }
}

// Every package name in `workspace`'s dependency closure, per package-lock.json, that is banned.
export function findBannedInLock(lock: Lock, workspace: string): string[] {
  const seen = new Set<string>();
  const banned = new Set<string>();
  const queue = [workspace];
  while (queue.length > 0) {
    const key = queue.pop() as string;
    if (seen.has(key)) continue;
    seen.add(key);
    const entry = lock.packages[key];
    if (!entry) continue;
    if (entry.link && entry.resolved) {
      queue.push(entry.resolved);
      continue;
    }
    for (const name of depNames(entry)) {
      if (isBanned(name)) banned.add(name);
      const dep = resolve(lock, key, name);
      if (dep) queue.push(dep);
    }
  }
  return [...banned];
}
