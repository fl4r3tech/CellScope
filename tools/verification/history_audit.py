"""Write the history inventory behind docs/PS3GHIDRASCRIPTS_CLAIMS.md.

    git clone --mirror https://github.com/clienthax/Ps3GhidraScripts pgs.git
    git -C pgs.git fetch origin '+refs/pull/*/head:refs/pull/*/head'
    python3 history_audit.py pgs.git OUT.tsv

Only reads the clone. Three kinds of rows, tab separated:

    commit  HASH  AUTHOR_DATE  COMMIT_DATE  NIDS  SYSCALLS  SUBJECT
    pull    NUMBER  HEAD  RESULT  SUBJECT
    search  TERM  COMMITS

NIDS and SYSCALLS are the number of lines in data/nids.txt and data/syscall.txt
plus the first 8 digits of the file's git blob, so an edited file shows even when
its length stays the same. RESULT is "on master" (the head commit itself is),
"same change as HASH" (master has a commit, or a run of commits ending there,
with the same git patch id), or "no match" (read by hand, see the claims file).
COMMITS are
the commits, on any branch or pull request, whose message or change holds TERM
(upper or lower case), or "none". Dates are cut to the day. No author names or addresses are written.
"""
import subprocess
import sys

MASTER = "refs/heads/master"
# what the claims file says is nowhere in the history, or only at its start
TERMS = ("MakePpcSig", "EBOOT", "relocation", "checkCanceled")


def git(repo, *args, data=None):
    return subprocess.run(["git", "-C", repo, *args], input=data, check=True,
                          capture_output=True).stdout


def text(repo, *args):
    return git(repo, *args).decode("utf-8", "replace").strip()


def data_file(repo, commit, path):
    line = text(repo, "ls-tree", commit, path)
    if not line:
        return "none"
    blob = line.split()[2]
    return f"{len(git(repo, 'cat-file', 'blob', blob).splitlines())}:{blob[:8]}"


def patch_id(repo, old, new):
    out = git(repo, "patch-id", "--stable", data=git(repo, "diff", old, new))
    return out.split()[0].decode() if out else ""


def main():
    repo, out = sys.argv[1], sys.argv[2]
    rows = []
    for line in text(repo, "log", "--branches", "--reverse", "--topo-order",
                     "--format=%h%x09%as%x09%cs%x09%s").splitlines():
        commit, author, committed, subject = line.split("\t", 3)
        rows.append(("commit", commit, author, committed,
                     data_file(repo, commit, "data/nids.txt"),
                     data_file(repo, commit, "data/syscall.txt"), subject))
    master = {}
    for commit in text(repo, "rev-list", "--no-merges", MASTER).splitlines():
        if text(repo, "rev-list", "--parents", "-1", commit).count(" "):
            master.setdefault(patch_id(repo, commit + "^", commit), commit[:7])
    heads = text(repo, "for-each-ref", "--format=%(refname)", "refs/pull/*/head").splitlines()
    for ref in sorted(heads, key=lambda r: int(r.split("/")[2])):
        head = text(repo, "rev-parse", ref)
        base = text(repo, "merge-base", head, MASTER)
        if base == head:
            result = "on master"
        else:
            commits = text(repo, "rev-list", "--no-merges", "--reverse", f"{base}..{head}").splitlines()
            whole = master.get(patch_id(repo, base, head))
            each = [master.get(patch_id(repo, c + "^", c)) for c in commits]
            same = whole or (each[-1] if each and all(each) else None)
            result = f"same change as {same}" if same else "no match"
        rows.append(("pull", ref.split("/")[2], head[:7], result,
                     text(repo, "log", "-1", "--format=%s", head)))
    for term in TERMS:
        hits = set(text(repo, "log", "--all", "-i", "--format=%h", f"--grep={term}").split())
        hits |= set(text(repo, "log", "--all", "-i", "--format=%h", f"-S{term}").split())
        rows.append(("search", term, " ".join(sorted(hits)) or "none"))
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            f.write("\t".join(row) + "\n")
    print(len([r for r in rows if r[0] == "commit"]), "commits,",
          len([r for r in rows if r[0] == "pull"]), "pull requests")


if __name__ == "__main__":
    main()
