package io.github.shuangxingtian.proxyvane.data;

import android.content.Context;
import android.content.SharedPreferences;
import android.widget.Toast;

import io.github.shuangxingtian.proxyvane.R;
import io.github.shuangxingtian.proxyvane.model.AppConfig;
import io.github.shuangxingtian.proxyvane.model.RuleAction;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/** Publish only successfully stored snapshots to the UI and VPN service. */
public final class ConfigStore {
    public interface Listener {
        void onConfigChanged();
    }

    private static ConfigStore instance;
    private final Context context;
    private final ConfigFile file;
    private final List<Listener> listeners = new CopyOnWriteArrayList<>();
    private AppConfig config;
    private boolean readable;

    public static synchronized ConfigStore get(Context context) {
        if (instance == null) instance = new ConfigStore(context.getApplicationContext());
        return instance;
    }

    private ConfigStore(Context context) {
        this.context = context;
        file = new ConfigFile(context.getFilesDir().toPath().resolve("config.json"));
        SharedPreferences flags = context.getSharedPreferences("config", Context.MODE_PRIVATE);
        try {
            config = file.read(!flags.getBoolean("initialized", false));
            flags.edit().putBoolean("initialized", true).apply();
            readable = true;
        } catch (IOException | SecurityException e) {
            // A placeholder for rendering only. Never start or save over an unreadable file.
            config = new AppConfig();
            config.defaultAction = RuleAction.BLOCK;
        }
    }

    public boolean isReadable() {
        return readable;
    }

    public AppConfig config() {
        return config;
    }

    public synchronized boolean update(Consumer<AppConfig> change) {
        if (!readable) {
            Toast.makeText(context, R.string.error_config_read, Toast.LENGTH_LONG).show();
            return false;
        }
        try {
            config = file.update(config, change);
        } catch (IOException | SecurityException e) {
            Toast.makeText(context, R.string.error_config_save, Toast.LENGTH_LONG).show();
            return false;
        }
        for (Listener listener : listeners) listener.onConfigChanged();
        return true;
    }

    public void addListener(Listener listener) {
        listeners.add(listener);
    }

    public void removeListener(Listener listener) {
        listeners.remove(listener);
    }
}
