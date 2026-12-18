// U2.16 step 2 desc-check: ack list and output lines (stub; the build follows the tests).
import type { DescAck, PairResult } from "./desc-check-eval.ts";

export const ACK_MAX_NOTE = 200;
export const DESC_ACKS: readonly DescAck[] = [];

const todo = (): never => {
  throw new Error("not implemented");
};
export function validateDescAcks(_acks: readonly unknown[]): string[] {
  return todo();
}
export function pairLine(_r: PairResult): string {
  return todo();
}
export function resultLines(_results: readonly PairResult[], _acks: readonly DescAck[]): { lines: string[]; void: number; unused: number } {
  return todo();
}
export function countTable(_results: readonly PairResult[]): string[] {
  return todo();
}
