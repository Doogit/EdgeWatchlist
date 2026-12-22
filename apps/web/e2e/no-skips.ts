// CI reporter: a skipped or fixme test fails the run, so a check cannot be switched off without anyone seeing it.
import type { FullConfig, FullResult, Reporter, Suite } from "@playwright/test/reporter";

export default class NoSkips implements Reporter {
  private suite: Suite | undefined;

  onBegin(_config: FullConfig, suite: Suite) {
    this.suite = suite;
  }

  async onEnd(_result: FullResult): Promise<{ status: FullResult["status"] } | undefined> {
    const skipped = (this.suite?.allTests() ?? []).filter((t) => t.outcome() === "skipped");
    if (skipped.length === 0) return undefined;
    for (const t of skipped) console.error(`skipped test: ${t.titlePath().filter(Boolean).join(" > ")}`);
    console.error(`${skipped.length} skipped or not run: the run fails`);
    return { status: "failed" };
  }

  printsToStdio() {
    return false;
  }
}
