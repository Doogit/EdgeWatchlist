export type DirsOpts = {
  os: "windows" | "darwin" | "linux";
  env: Record<string, string | undefined>;
  home: string;
  stateDir?: string;
};

export function resolveDirs(_opts: DirsOpts): { data: string; state: string; config: string } {
  throw new Error("not implemented");
}

export function ensureDir(_path: string): void {
  throw new Error("not implemented");
}

export function writePrivateFile(_path: string, _data: string | Uint8Array): void {
  throw new Error("not implemented");
}

export function checkPerms(_path: string): string[] {
  throw new Error("not implemented");
}
