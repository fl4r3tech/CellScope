# Releasing

Follow these steps every time, in order. Each step says what you should see.

## 1. Run the release check

```
python tools/release_check.py --private-terms ..\release_private_terms.txt
```

**You should see** `RELEASE CHECK: PASS` as the last line.

**If you see `FAIL`**, each `FAIL` line names the file, the line number, and what
matched. Fix every one and run the check again. Do not tag a release with a
failing check, not even "just this once" for a single hit.

The check scans the git history as well as the files, including every author and
committer name and e-mail, and every commit and tag message. Those fields never
appear in a file, so a machine name or a real e-mail address in them would
otherwise slip through. This repository sets its own commit identity in
`.git/config`, which overrides your global git config, and its e-mail is
deliberately left blank. Check it with `git config user.email` before you commit.

The private-terms file sits next to this folder, not inside it, on purpose. It
lists the things you do not want published, so it must never be committed, and
the script refuses to run if you move it into the repository.

## 2. Bump the version and the changelog

Change the version in **both** `pyproject.toml` and `src/cellscope/__init__.py`.
The two must match. Add a `## vX.Y.Z (YYYY-MM-DD): ...` section at the top of
`CHANGELOG.md`, because it becomes the release text.

## 3. Commit, tag, and push

Run the release check once more first, then:

```
git add -A
git commit -m "Release vX.Y.Z"
git tag -a vX.Y.Z -m "CellScope vX.Y.Z"
git push --follow-tags
```

The tag must be annotated (`-a`). `--follow-tags` only pushes annotated tags, so
a plain `git tag vX.Y.Z` would stay on your machine.

**You should see** the new tag under **Tags** on the repository page.

## 4. Publish the release

On GitHub, go to **Releases**, then **Draft a new release**. Pick the new tag,
title it `CellScope vX.Y.Z`, paste that version's `CHANGELOG.md` section as the
text, and click **Publish release**.
