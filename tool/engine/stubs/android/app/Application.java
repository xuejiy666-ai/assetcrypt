package android.app;

/** Compile-only Android API, never included in runtime.dex. */
public class Application extends android.content.ContextWrapper {
    public Application() { super(null); }
    protected void attachBaseContext(android.content.Context base) {}
}
