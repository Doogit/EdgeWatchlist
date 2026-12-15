// Moved from dirs.test.ts: Deno.symlink checks for unscoped --allow-read and --allow-write whatever
// the paths, so CI runs files named *.unscoped.test.ts in a separate invocation with bare read and
// write (and no net), and ignores them in the scoped one (net-flags.ts CLI_RUN).
import { strict as assert } from "node:assert";
import { writePrivateFile } from "../src/dirs.ts";

// Unix-only (symlinks, file modes): skipped on Windows.
const isWindows = Deno.build.os === "windows";

const mode = async (p: string) => ((await Deno.lstat(p)).mode ?? 0) & 0o777;
const tmpLeft = async (dir: string) => {
  const left: string[] = [];
  for await (const e of Deno.readDir(dir)) if (e.name.endsWith(".tmp")) left.push(e.name);
  return left;
};

Deno.test({
  name: "writePrivateFile: a symlink target is replaced, never written through",
  ignore: isWindows,
  fn: async () => {
    const root = await Deno.makeTempDir();
    try {
      const other = `${root}/other`;
      const p = `${root}/link.json`;
      await Deno.writeTextFile(other, "untouched");
      await Deno.chmod(other, 0o644);
      await Deno.symlink(other, p);
      writePrivateFile(p, "secret");
      assert.equal(await Deno.readTextFile(other), "untouched");
      assert.equal(await mode(other), 0o644);
      const st = await Deno.lstat(p);
      assert.equal(st.isSymlink, false);
      assert.equal(st.isFile, true);
      assert.equal(await mode(p), 0o600);
      assert.equal(await Deno.readTextFile(p), "secret");
      assert.deepEqual(await tmpLeft(root), []);
    } finally {
      await Deno.remove(root, { recursive: true });
    }
  },
});
