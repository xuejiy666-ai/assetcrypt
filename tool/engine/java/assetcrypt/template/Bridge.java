package assetcrypt.template;

import android.content.Context;
import android.content.res.AssetFileDescriptor;
import android.content.res.AssetManager;
import android.os.ParcelFileDescriptor;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.TreeSet;
import top.canyie.pine.Pine;
import top.canyie.pine.PineConfig;
import top.canyie.pine.callback.MethodHook;

public final class Bridge {
    private static final String CALLERS = "CALLERS_PLACEHOLDER";
    private static final Set<String> callers = Collections.unmodifiableSet(
            new HashSet<String>(Arrays.asList(CALLERS.split("\n"))));
    private static String[] resourceNames;
    private static boolean installed;

    private static native byte[] read(AssetManager assets, String name) throws IOException;
    private static native String[] names() throws IOException;
    private static native boolean member(AssetManager assets) throws IOException;
    private static native int descriptor(byte[] bytes) throws IOException;

    public static synchronized void initialize(Context base) throws Exception {
        if (installed) return;
        resourceNames = names();
        PineConfig.debug = false;
        PineConfig.debuggable = false;
        PineConfig.libLoader = new Pine.LibLoader() {
            @Override public void loadLib() { System.loadLibrary("assetcrypt_pine"); }
        };
        Pine.ensureInitialized();
        Pine.disableJitInline();
        MethodHook hook = new MethodHook() {
            @Override public void beforeCall(Pine.CallFrame frame) {
                try {
                    if (!allowed()) return;
                    String path = (String) frame.args[0];
                    if (path == null) return; // Preserve framework null-argument behavior.
                    if (frame.method.getName().equals("open") && frame.args.length == 2) {
                        int mode = ((Integer) frame.args[1]).intValue();
                        if (mode < 0 || mode > 3) return; // Let AssetManager reject invalid modes.
                    }
                    if (frame.method.getName().equals("list")) {
                        if (!member((AssetManager) frame.thisObject)) return;
                        TreeSet<String> result = new TreeSet<String>();
                        String prefix = path.isEmpty() ? "" : path + "/";
                        for (String name : resourceNames) {
                            if (!name.startsWith(prefix)) continue;
                            String rest = name.substring(prefix.length());
                            int slash = rest.indexOf('/');
                            if (!rest.isEmpty()) result.add(slash < 0 ? rest : rest.substring(0, slash));
                        }
                        frame.setResult(result.toArray(new String[0]));
                        return;
                    }
                    byte[] data = read((AssetManager) frame.thisObject, path);
                    if (data == null) return;
                    if (frame.method.getName().equals("openFd")) {
                        ParcelFileDescriptor fd = null;
                        try {
                            fd = ParcelFileDescriptor.adoptFd(descriptor(data));
                            AssetFileDescriptor result = new AssetFileDescriptor(fd, 0, data.length);
                            frame.setResult(result);
                            fd = null;
                        } finally {
                            Arrays.fill(data, (byte) 0);
                            if (fd != null) fd.close();
                        }
                    } else {
                        frame.setResult(new ByteArrayInputStream(data) {
                            @Override public void close() throws IOException {
                                Arrays.fill(buf, (byte) 0);
                                pos = count;
                            }
                        });
                    }
                } catch (Throwable failure) {
                    // Pine logs and swallows exceptions thrown by callbacks. Explicitly fail the call.
                    frame.setThrowable(failure);
                }
            }
        };
        Pine.hook(AssetManager.class.getDeclaredMethod("open", String.class), hook);
        Pine.hook(AssetManager.class.getDeclaredMethod("open", String.class, int.class), hook);
        Pine.hook(AssetManager.class.getDeclaredMethod("openFd", String.class), hook);
        Pine.hook(AssetManager.class.getDeclaredMethod("list", String.class), hook);
        installed = true;
    }

    private static boolean allowed() {
        String own = Bridge.class.getName();
        for (StackTraceElement frame : Thread.currentThread().getStackTrace()) {
            String type = frame.getClassName();
            if (type.equals(own) || type.startsWith(own + "$")
                    || type.startsWith("java.") || type.startsWith("javax.")
                    || type.startsWith("jdk.") || type.startsWith("sun.reflect.")
                    || type.startsWith("dalvik.") || type.startsWith("android.")
                    || type.startsWith("top.canyie.pine.")) continue;
            return callers.contains(type + "#" + frame.getMethodName());
        }
        return false;
    }
}
