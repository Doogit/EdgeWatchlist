// Lint: no analytics or telemetry package in the web app (CLAUDE.md rule 3, D-68).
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
];

const FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

export function findBannedPackages(pkg: Record<string, unknown>): string[] {
  const names = FIELDS.flatMap((f) => Object.keys((pkg[f] as Record<string, string> | undefined) ?? {}));
  return names.filter((n) => BANNED.some((re) => re.test(n)));
}
