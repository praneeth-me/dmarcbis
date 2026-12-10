# CLAUDE.md

Guidance for Claude Code working on `dmarcbis`, a parser and validator for DMARC
records against RFC 9989. Start with [README.md](README.md) and
[CONTRIBUTING.md](CONTRIBUTING.md); this file holds the decisions and the
reasons for them.

```bash
npm ci
npm run typecheck
npm test
npm run demo
```

## Working here

- This repository is the source of truth. Work on a branch and open a PR.
- This is a public repo and the artifact people evaluate: docs updated with the
  code, a CHANGELOG entry for anything user-visible, tests for new behaviour.
- Consumers install it from git pinned to a commit, so a merge reaches them
  only when they move the pin. `exports` and `files` decide what they get;
  `test/package.test.ts` checks the packed file list.
- Maintenance means checking open PRs and security alerts, verifying and
  merging them.
- Check every claim against the RFC section it rests on and use that section's
  own terms. A `SHOULD` isn't a `MUST`.

## Diagnostic severity means something specific

`error` means **the published policy is not the policy in force** — a
disregarded record, or RFC 9989 §4.10.1's fallback triggered by an
absent/invalid `p`/`sp`/`np`. Nothing else earns it. §4.8 requires receivers to
discard a syntax error "in favor of default values (if any) or ignored
outright", so a malformed tag in an otherwise sound record is a `warning`: the
record still applies, but something in it isn't doing what it appears to.

The trap this exists to avoid: an invalid `sp=` does not disable `sp=`. It
discards the record's entire enforcement, `p=reject` included. Reporting that
as a tag-scoped error tells an operator the opposite of the truth.

`code` values are the stable API and never change meaning — a new situation
gets a new code. `severity` is a judgement and can be re-tuned against the RFC;
note it in `CHANGELOG.md`.

`info` is a third thing, not a weak warning: the record may be entirely correct
and the finding is context the operator can't get from the record text.

**`t=y` downgrades one level, it does not suspend the policy** (RFC 9989 §4.7).
`p=reject; t=y` quarantines. This was got wrong once; the tests assert the
*wording* of that diagnostic, not just its presence, so it can't regress to a
vague "this is a test".

## RFC 9990 and 9991: the scope they leave is deliberate

Both companion RFCs were audited line by line against the library. They specify
report **formats and delivery**; every policy-record tag stays in RFC 9989
§4.7, which is what `validate()` checks. So "no report parsing" in the README
is a settled boundary — don't re-derive it, and don't widen the library toward
parsing XML aggregate reports without a decision to change what it is.

They bear on a *record* in exactly three places, all implemented:

- **RFC 9990 §4 external destination verification** (RFC 9991 §5 applies it to
  `ruf` verbatim). A `rua`/`ruf` host outside the publishing domain must be
  authorised by a `<policy-domain>._report._dmarc.<host>` TXT record, or the
  receiver **MUST ignore that URI** — reports stop with no error anywhere.
- **RFC 9991 §2** forbids report *generators* from acting on `ruf=` in a
  `psd=y` record, which is what makes `psd-ruf-prohibited` an `error` rather
  than advice. Its "unless there are specific agreements between the interested
  parties" caveat is out-of-band and unknowable here, so the message names it.
- **RFC 9991 §7** — many large providers disable failure reporting outright, so
  an empty `ruf=` mailbox is the expected outcome (`ruf-rarely-honoured`).

Two RFC 9990 findings *confirm* existing decisions, so don't "tidy" them away:
§3.5.3 allows future URI schemes (hence no scheme allow-list), and §7.2 states
aggregate reports contain no personal information (hence the privacy warning is
scoped to `ruf`, never `rua`).

## `external-report-destination` is `info` for structural reasons

`validate()` takes an optional `ValidateOptions` second argument
(`{ policyDomain }`) that switches this check on; omitted, the diagnostic never
fires and every other finding is unchanged.

It cannot be promoted to `warning` or `error`, and the reason won't expire:

1. The library resolves no DNS, so whether the authorisation record exists is
   unanswerable here. The finding is a prompt with the exact name to `dig`.
2. RFC 9990 §4 compares **Organizational Domains**, not hostnames — that's the
   output of RFC 9989's tree walk, and there is no PSL here either. The
   DNS-suffix test in `validate.ts` is the nearest honest approximation: equal
   and subdomain-related names are correctly silent, and siblings
   (`mail.example.com` → `reports.example.com`) are the known false positive,
   which the message concedes rather than bluffing.

The general form: **a record with no findings is well-formed and current, not
working.** Anything requiring DNS is outside what a record-text validator can
see.

## Before an npm release

`main`/`types`/`exports` point at TypeScript source, which suits a bundler but
breaks consumers on older Node, CommonJS, or any toolchain expecting
JavaScript (Node also refuses to strip types under `node_modules`). That needs
a build emitting `.js` + `.d.ts` first. `private: true` stays set until then —
`npm publish` refuses while it is, deliberately.
