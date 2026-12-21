import type { ReactElement } from "react";
import type { Load } from "../data.tsx";

export function SafeTable(_: { load: Load; onRetry: () => void; today: string }): ReactElement {
  throw new Error("not implemented");
}
