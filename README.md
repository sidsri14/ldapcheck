# ldapcheck

Audit LDAP query code for the shapes behind LDAP injection: concatenated
filters, f-string and `.format`/`%` filter templates, `ldapsearch` CLI
strings, raw request values passed as filters, hardcoded bind passwords,
and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/ldapcheck.js check <file>
node bin/ldapcheck.js check <file> --json --fail-on-high
node bin/ldapcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| L001 | high | LDAP filter shape + `"..." +` concatenation |
| L002 | high | LDAP filter shape + `f"...{value}"` f-string |
| L003 | high | `ldapsearch` line with substitution |
| L004 | medium | LDAP filter shape + `.format(` |
| L005 | medium | LDAP filter shape + `"..." % x` |
| L006 | medium | `.search(`/`search_s(` called with request/params value |
| L007 | low | `password = "..."` with a non-placeholder value |
| L008 | low | file declares itself an example |

`#`/`//`/`*` comments and `ldapcheck:ignore` exempt line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/ldapcheck.js check examples/sloppy.js
score=88 high=1 medium=0 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (literal-filter
queries stay silent, commented lines stay silent), multi-finding
aggregation, scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no directory is queried, no
  bind is attempted, nothing is evaluated.
- Cannot track data flow across assignments, or what escaping the
  directory client already applies upstream.
- A clean report means no obvious LDAP injection shape, not "queries
  are safe".

## License

MIT
