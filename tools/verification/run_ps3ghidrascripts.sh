#!/bin/bash
# Run Ps3GhidraScripts unmodified, the way its README's "Headless mode" section
# says, then write what the program holds with DumpPs3State.java (read only).
#
#   GHIDRA=<Ghidra 11.4.2 folder> PGS=<Ps3GhidraScripts checkout> \
#     ./run_ps3ghidrascripts.sh <binary> <work folder>
#
# Ghidra 11.4.2, because DefinePS3Syscalls.java does not compile on 12.2 (see
# docs/PS3GHIDRASCRIPTS_CLAIMS.md). Its README also asks for
# <register name="r2"/> in the <unaffected> list of ppc_64_32.cspec.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mkdir -p "$2" && cd "$2" && pwd)
B=$(basename "$1")
cp "$1" "$W/"
cd "$W"
"$GHIDRA/support/analyzeHeadless" "$W" proj -import "$B" -processor PowerPC:BE:64:A2ALT-32addr \
  -cspec default -noanalysis -scriptPath "$PGS/ghidra_scripts" -postScript AnalyzePs3Binary.java > step1.log 2>&1
"$GHIDRA/support/analyzeHeadless" "$W" proj -process "$B" -scriptPath "$PGS/ghidra_scripts" \
  -preScript Ps3DisableNoReturnDiscovery.java -postScript DefinePS3Syscalls.java > step2.log 2>&1
"$GHIDRA/support/analyzeHeadless" "$W" proj -process "$B" -noanalysis -readOnly \
  -scriptPath "$HERE" -postScript DumpPs3State.java "$W/state.tsv" > dump.log 2>&1
echo "state written to $W/state.tsv"
