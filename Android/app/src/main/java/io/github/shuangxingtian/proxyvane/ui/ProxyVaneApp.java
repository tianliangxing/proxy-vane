package io.github.shuangxingtian.proxyvane.ui;

import android.app.Application;

public final class ProxyVaneApp extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        // Apply saved light/dark/system theme; intentionally skip DynamicColors so the warm palette stays consistent.
        AppearancePrefs.applyTheme(this);
    }
}
