import ghidra.GhidraClassLoader;
import ghidra.GhidraLauncher;

/** Keep the application JARs off the parent loader so extension discovery follows Ghidra's launch path. */
public final class HostSmokeLauncher {
    public static void main(String[] args) throws Exception {
        GhidraLauncher.initializeGhidraEnvironment();
        var loader=(GhidraClassLoader)ClassLoader.getSystemClassLoader();
        loader.addPath(args[3]);
        loader.loadClass("HostSmoke").getMethod("main",String[].class).invoke(null,(Object)args);
    }
}
