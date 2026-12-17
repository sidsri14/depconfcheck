# depconfcheck

Audit npm manifests and `.npmrc` text for dependency-confusion shapes:

- `publishConfig` + `access: public`, or `npm publish --access public`
- a scoped registry (`@scope:registry`) pointed at the public npm registry
- `publishConfig` registry pointed at `registry.npmjs.org` / `registry.yarnpkg.com`
- `always-auth=false` in `.npmrc`
- wildcard / `latest` version ranges inside dependencies
- self-declared examples/fixtures

## Run

Node 20+, no dependencies:

```sh
node bin/depconfcheck.js check <file>
node bin/depconfcheck.js check <file> --json --fail-on-high
node bin/depconfcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| D001 | high | `publishConfig` appears within 4 lines of `access: public`, or a line runs `npm publish ... --access public` |
| D002 | high | `@scope:registry=` points at `registry.npmjs.org` or `registry.yarnpkg.com` |
| D003 | medium | `publishConfig` appears within 4 lines of a `registry` value at public npm/yarn |
| D004 | medium | a line sets `always-auth=false` |
| D005 | medium | a `dependencies`/`devDependencies`/`optionalDependencies`/`peerDependencies` block has a `"*"`, `"latest"`, or `"x"` range within 5 lines |
| D006 | low | file declares itself an example / fixture |

`#`, `//`, `/*`, `*` comment lines and `depconfcheck:ignore` lines are skipped
by line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.
`pass` is false when any high finding exists.

## Example

```sh
$ node bin/depconfcheck.js check examples/sloppy.js
depconfcheck depconfcheck/report/v1 lines=11
score=63 high=2 medium=3 low=1 pass=false
```

## Tests

```sh
npm test
```

18 tests cover each rule's firing and non-firing case, comment exemptions,
multi-finding aggregation, scoring, formatting, and rule listing.

## Limits

- Reads text with line-scoped regexes — nothing runs, no registry is queried,
  no package is installed.
- Cannot resolve lockfiles, workspace overrides, or registry auth configured
  outside the scanned files.
- Proximity pairing (within 4–5 lines) may miss multi-line JSON blocks with
  long nesting; use `depconfcheck:ignore` on reviewed lines.
- A clean report means "no obvious dependency-confusion shape", not "the
  package cannot be confused".

## License

MIT
