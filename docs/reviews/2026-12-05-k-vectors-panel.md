# K-VECTORS consensus panel (2026-12-05)

Gate K-VECTORS (P3b, U4.14, D-69), decided by a consensus panel instead of the owner's own labels (the owner 2026-12-05, DECISIONS dated line).

## Method

- Three labellers, each in its own context, blind to each other and to any condition code. Lenses: spec-literal (FIRST.org CVSS v3.1 and v4.0 specification text), MSP reader, and skeptic (ADP rows, v4.0 UI:P and UI:A, PR:L, AV:A).
- Each labeller read only `docs/pilot/2026-12-02-cvss-vector-labels.md` and the FIRST.org specifications. Each gave phrases only from the D-69 fixed vocabulary, with a one-line reason per row.
- A row passes only if all three gave the same phrase set.
- Verification: the orchestrator (a separate context from the labellers) checked each of the 20 agreed lines against its vector's AV, PR and UI values. Every one matches: AV:N is "network", AV:A "adjacent network", AV:L "local", AV:P "physical access"; PR:N is "no login", PR:L "needs any valid account", PR:H "needs an admin account"; UI:R, UI:P and UI:A are "needs a user action".
- P3b's builder works in a separate context and gets these labels as its oracle before any condition code exists.

## Result

All 20 rows were unanimous, and none goes to the owner. The labels are in the sheet's "Expected line" column. P3b's W3 condition is met.

## Vocabulary gaps for the owner (D-69 is unchanged; not applied)

The labellers raised these. Changing the vocabulary is a decision, so they are listed, not applied:

1. **PR:L example (all three labellers).** "needs any valid account (for example a VPN user)" is used for PR:L on an AV:L row (row 11), where the account is a local low-privilege user. The VPN example may mislead there. Suggested: "needs a basic user account".
2. **UI:P and UI:A both become "needs a user action" (all three).** The line loses the difference between passive (the user only views something) and active (the user must click or approve).
3. **AT:P and AC:H are not shown (two labellers).** Rows 1, 3, 6 and 13 work only under extra conditions. This may be out of scope by design.
4. **S:C and v4.0 subsequent-system impact are not shown (one labeller).** Rows 3, 10, 13, 16, 17 and 18.
5. **No phrase says the vector came from CISA-ADP rather than the vendor (one labeller).** Rows 7, 10 and 11.

## Run

Workflow `panel-k-vectors`, run `wf_426f1b46-f42`: 3 agents, 0 errors.
