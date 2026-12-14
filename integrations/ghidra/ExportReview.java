// Export bounded C pseudocode for a separately analyzed, trusted program.
//@category ExSoftware
import com.google.gson.Gson;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import java.nio.file.*;
import java.util.*;

public class ExportReview extends GhidraScript {
    public void run() throws Exception {
        var decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) throw new IllegalStateException("Program unavailable");
            var functions = new ArrayList<Map<String,String>>();
            int length = 0;
            boolean truncated = false;
            for (var fn : currentProgram.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                if (fn.isExternal()) continue;
                if (functions.size() == 512 || length >= 600000) { truncated = true; break; }
                var result = decompiler.decompileFunction(fn, 10, monitor);
                var dc = result.getDecompiledFunction();
                String code = result.decompileCompleted() && dc != null ? dc.getC() : "";
                if (code.length() > 32768) { code = ""; truncated = true; }
                length += code.length();
                functions.add(Map.of("address","0x"+Long.toHexString(fn.getEntryPoint().getOffset()),
                                     "name",fn.getName(),"code",code));
            }
            String json = new Gson().toJson(Map.of("schema","exsoftware.ghidra","version",1,
                "engine",Application.getApplicationVersion(),"sha256",currentProgram.getExecutableSHA256(),
                "language",currentProgram.getLanguageID().toString(),"truncated",truncated,"functions",functions));
            if (json.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 4194304)
                throw new IllegalStateException("Export exceeds four MiB");
            Files.writeString(Path.of(getScriptArgs()[0]), json, StandardOpenOption.CREATE_NEW);
        } finally { decompiler.dispose(); }
    }
}
