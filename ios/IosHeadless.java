// Bypass AWT Taskbar initialization on iOS (Ghidra.java calls Taskbar.isTaskbarSupported()
// which throws UnsatisfiedLinkError on OpenJDK for iOS). Launch GhidraLaunchable directly.
public class IosHeadless {
    public static void main(String[] args) throws Exception {
        ghidra.GhidraLauncher.launch(args);
    }
}
