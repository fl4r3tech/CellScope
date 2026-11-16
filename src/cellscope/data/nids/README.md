# NID databases

Drop tables into this folder and they load automatically. CellScope also reads
any directories listed in `CELLSCOPE_NID_PATH`, separated by `:`, and any folder
you pass with `--nids DIR`.

## Formats

**JSON, per library.** This is the format that `cellscope nids` writes out:

```json
{
  "sysPrxForUser": { "0x744680A2": "sys_initialize_tls", "0x24A1EA07": "sys_ppu_thread_create" },
  "cellFs":        { "0x718BF5F8": "cellFsOpen" }
}
```

**Text.** This format is loose and forgiving, and it is what most community lists
look like:

```
[cellFs]
0x718BF5F8 cellFsOpen
0x4D5FF8E2,cellFsRead
cellFsClose = 0x2CB51F0D

# a bare name: the NID is computed from it
cellFsWrite
```

## The two kinds of entry

An entry whose NID came **from the table** is external truth. An entry whose NID
CellScope **computed** from the name is only as good as the hash constant in
`cellscope/ps3/nid.py`.

`cellscope nids` keeps the two apart. The hash self-check only counts external
pairs, because checking a hash against numbers that the same hash produced
always passes and tells you nothing. To validate the algorithm for real, run:

    cellscope nids --resolve /path/to/EBOOT.elf

A nonzero resolution rate against a binary you did not generate is the proof.

## Where to get tables

CellScope ships only a small seed of well-known names, in `ps3_common.txt` in
this folder. The best source is your own modules: `cellscope nids --harvest-dir`
builds a table from them, and its exact pairs come straight from the binaries.
Community lists work too.

A large table baked into a release goes stale, which is exactly the failure this
toolkit exists to avoid. Point CellScope at whichever table you trust, and it
will tell you how well that table performs on your binary.
