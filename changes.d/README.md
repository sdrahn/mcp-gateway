# changes.d: the changes since the last release

A change that users notice gets its changelog entry here, as a file of
its own, in the pull request that makes the change. `CHANGELOG.md`
itself is written only at a release, so two pull requests never change
the same lines of it. (The same as Custos.)

## A fragment

`changes.d/<topic>.<kind>.md`, for example
`changes.d/connector-redirects.fixed.md`:

```markdown
- `mcp-http-connector` follows redirects within the `url`'s scheme,
  host and port only; it followed them to any origin before (#505).
```

- `<topic>`: lower-case letters, digits and `-`; the branch's topic
  does well.
- `<kind>`: the heading the entry goes under: `added`, `changed`,
  `deprecated` (what goes away in the next minor release, with a
  warning until then), `removed`, `fixed` or `security`.
- The content: one or more list items, written as they will stand in
  `CHANGELOG.md`: `- ` for an item, two spaces for its further lines.
  Say what changes for someone who runs mcp-gateway, what was there
  before, and the issue or decision (`#505`, `D26`).

A pull request with entries of two kinds adds two files. A change
nobody notices from outside (a refactoring, a test, CI) needs none.

## At a release

`changes.d/intro.md`, written for the release, is its introduction:
what the release is about and what to know when upgrading (no heading
of its own).

On the release branch, in the release's commit (packaging/suse/README.md,
"Releases"):

```bash
tools/changelog show                    # the section as it stands
tools/changelog release vX.Y.Z [DATE]   # into CHANGELOG.md; removes the fragments
```

Then on main, in the pull request that follows the release:

```bash
git fetch origin tag vX.Y.Z
tools/changelog adopt vX.Y.Z    # the tag's section into CHANGELOG.md;
                                # removes the fragments it released
```

`adopt` removes a fragment when the tag's section holds its text word
for word: what the release took. Fragments of changes that are on main
only stay for the next release.

A fix for a release branch takes its fragment along, so the fix's
release lists it and `adopt` removes it from main afterwards. Write the
fragment once, on main, and do not change its text on the branch.

`tools/changelog check` says whether every file here is a fragment; the
tests run it (`make check`), and `tools/check-release` refuses a
release commit that still has fragments.
