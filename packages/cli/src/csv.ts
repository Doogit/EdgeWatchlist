// Inventory CSV parsing and row validation (docs/csv-spec.md, spec version 1.0).
// Scope (U4.4a): bytes in, typed result out. No file I/O, no catalog resolution (U4.4b).
// Rule 2: a row that fails is returned as unverified with a reason and its 1-based
// source line. It is never dropped. File-level failures are a typed `FileError`.

/** The eight known columns (spec section 2). */
export const KNOWN_COLUMNS = [
  "client",
  "device",
  "vendor",
  "product",
  "version",
  "model",
  "internet_facing",
  "criticality",
] as const;
export type KnownColumn = (typeof KNOWN_COLUMNS)[number];

/** Spec section 4. "MB" is 10,000,000 bytes. Lengths count Unicode code points. */
export const MAX_FILE_BYTES = 10_000_000;
export const MAX_ROWS = 20_000;
export const MAX_LENGTH: Readonly<Record<"client" | "device" | "vendor" | "product" | "model" | "version" | "criticality", number>> = {
  client: 200,
  device: 200,
  vendor: 200,
  product: 200,
  model: 200,
  version: 100,
  criticality: 20,
};

/** Spec section 9, level "file". The run stops with exit code 1 and no results. */
export type FileErrorCode =
  | "invalid_utf8"
  | "lone_cr"
  | "empty_file"
  | "header_only"
  | "file_too_large"
  | "too_many_rows"
  | "header_delimiter"
  | "missing_column"
  | "duplicate_header"
  | "unterminated_quote";

export type FileError = {
  code: FileErrorCode;
  /** Section 9 wording. */
  message: string;
  /** 1-based line the message names (lone_cr, header_*, missing_column, duplicate_header, unterminated_quote). */
  line?: number;
  /** invalid_utf8: byte offset of the first bad byte. */
  offset?: number;
  /** missing_column and duplicate_header: the known column concerned. */
  column?: KnownColumn;
};

/** Spec section 9, level "row" (the row becomes unverified). */
export type UnverifiedReasonCode =
  | "wrong_cell_count"
  | "required_blank"
  | "cell_too_long"
  | "conflicting_duplicate"
  | "malformed_quote";

export type UnverifiedRow = {
  /** 1-based line where the record starts. */
  line: number;
  code: UnverifiedReasonCode;
  /** Section 9 wording, "Line N: ...". */
  reason: string;
  /** required_blank and cell_too_long: the column concerned. */
  column?: KnownColumn;
  /** conflicting_duplicate: the lines of the other rows of the same device. */
  otherLines?: number[];
  /** Raw values of known columns only (never unknown columns). Absent where the cells cannot be mapped. */
  raw?: Partial<Record<KnownColumn, string>>;
};

/** A row that passed validation; U4.4b resolves vendor and product against the catalog. */
export type ValidRow = {
  line: number;
  /** The first spelling seen for this client (spec section 3, key rule). */
  client: string;
  device: string;
  vendor: string;
  product: string;
  /** Text, never coerced. */
  version: string;
  model?: string;
  /** Parsed tag; undefined when blank, invalid or dropped by a differing duplicate. */
  internetFacing?: boolean;
  /** low=1, medium=2, high=3. Undefined when blank, invalid or dropped. */
  criticality?: 1 | 2 | 3;
  /** The raw text of an invalid tag (kept for the priority code, spec section 5). */
  internetFacingInvalid?: string;
  criticalityInvalid?: string;
};

/** Spec section 9, level "warning". The row keeps its verdict. */
export type WarningCode =
  | "duplicate_repeat"
  | "duplicate_tag_differs"
  | "duplicate_tag_blank"
  | "client_spelling_merged"
  | "internet_facing_invalid"
  | "criticality_invalid";

export type CsvWarning = {
  line: number;
  code: WarningCode;
  /** Section 9 wording, "Line N: ...". */
  message: string;
  /** The earlier line named in duplicate and spelling warnings. */
  otherLine?: number;
  column?: KnownColumn;
};

export type CsvParseOk = {
  ok: true;
  /** Valid rows in file order. */
  rows: ValidRow[];
  /** Every failed row in file order. */
  unverified: UnverifiedRow[];
  /** Warnings in file order. */
  warnings: CsvWarning[];
  /** Data rows read, not counting ignored blank lines. */
  rowsRead: number;
  /** True if any row used 1, 2 or 3 in criticality (summary note, spec section 5). */
  criticalityNumbersUsed: boolean;
};
export type CsvParseFailed = { ok: false; error: FileError };
export type CsvParseResult = CsvParseOk | CsvParseFailed;

/** Parse an inventory CSV from raw file bytes. Pure: no I/O. Never throws on bad input. */
export function parseInventoryCsv(_bytes: Uint8Array): CsvParseResult {
  throw new Error("not implemented");
}
