package assetcrypt.template;

import android.app.Application;
import android.content.Context;

/** The packager changes the superclass and both super references to the original Application. */
public final class Boot extends Application {
    static { System.loadLibrary("assetcrypt_boot"); }

    private static native void start(Context base);

    @Override protected void attachBaseContext(Context base) {
        start(base);
        super.attachBaseContext(base);
    }
}
