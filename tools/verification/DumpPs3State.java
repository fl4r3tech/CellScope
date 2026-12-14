// Read-only: writes what is in the current program after Ps3GhidraScripts ran.
// Written for the CellScope comparison; changes nothing in the program.
//@category Analysis
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.mem.*;
import java.io.*;
import java.math.BigInteger;

public class DumpPs3State extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String out = getScriptArgs()[0];
        try (PrintWriter w = new PrintWriter(new FileWriter(out))) {
            w.println("#language\t" + currentProgram.getLanguageID() + "\t" + currentProgram.getCompilerSpec().getCompilerSpecID());
            for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
                if (s.getSource() == SourceType.DEFAULT) continue;
                w.println("sym\t" + s.getAddress() + "\t" + s.getSymbolType() + "\t" + s.getSource() + "\t" + s.getParentNamespace().getName(true) + "\t" + s.getName());
            }
            FunctionIterator fi = currentProgram.getFunctionManager().getFunctions(true);
            int nf = 0;
            while (fi.hasNext()) { Function f = fi.next(); nf++;
                w.println("fn\t" + f.getEntryPoint() + "\t" + f.getBody().getNumAddresses() + "\t" + f.getName()); }
            w.println("#functions\t" + nf);
            // every sc instruction and what reference it carries
            Listing l = currentProgram.getListing();
            InstructionIterator ii = l.getInstructions(true);
            while (ii.hasNext()) {
                Instruction in = ii.next();
                if (!"sc".equals(in.getMnemonicString())) continue;
                Function f = currentProgram.getFunctionManager().getFunctionContaining(in.getAddress());
                StringBuilder refs = new StringBuilder();
                for (Reference r : in.getReferencesFrom()) {
                    Symbol t = currentProgram.getSymbolTable().getPrimarySymbol(r.getToAddress());
                    refs.append(r.getReferenceType() + ":" + r.getToAddress() + ":" + (t == null ? "" : t.getName()) + ";");
                }
                w.println("sc\t" + in.getAddress() + "\t" + (f == null ? "-" : f.getEntryPoint().toString()) + "\t" + refs);
            }
            Register r2 = currentProgram.getProgramContext().getRegister("r2");
            for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
                BigInteger v = currentProgram.getProgramContext().getValue(r2, b.getStart(), false);
                w.println("block\t" + b.getName() + "\t" + b.getStart() + "\t" + b.getEnd() + "\t" + (b.isExecute() ? "x" : "-") + "\tr2=" + (v == null ? "none" : v.toString(16)));
            }
            Bookmark[] dummy = null;
            java.util.Iterator<Bookmark> bi = currentProgram.getBookmarkManager().getBookmarksIterator();
            while (bi.hasNext()) { Bookmark b = bi.next();
                if (b.getCategory().equals("System Call")) w.println("bookmark\t" + b.getAddress() + "\t" + b.getComment()); }
        }
    }
}
