package io.github.shuangxingtian.proxyvane.data;

import io.github.shuangxingtian.proxyvane.model.AppConfig;
import io.github.shuangxingtian.proxyvane.model.ConfigJson;

import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.function.Consumer;

/** Do not publish a configuration until its replacement is on disk. */
final class ConfigFile {
    private final Path path;

    ConfigFile(Path path) {
        this.path = path;
    }

    AppConfig read(boolean initialize) throws IOException {
        // A legacy AtomicFile backup is evidence of an existing installation.
        if (initialize && Files.notExists(path) && Files.notExists(path.resolveSibling(path.getFileName() + ".bak"))) {
            AppConfig first = new AppConfig();
            write(first);
            return first;
        }
        try {
            return ConfigJson.fromJson(new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
        } catch (IllegalArgumentException invalid) {
            throw new IOException("Invalid configuration", invalid);
        }
    }

    AppConfig update(AppConfig current, Consumer<AppConfig> change) throws IOException {
        AppConfig next = ConfigJson.fromJson(ConfigJson.toJson(current));
        change.accept(next);
        write(next);
        return next;
    }

    private void write(AppConfig next) throws IOException {
        Path temp = Files.createTempFile(path.getParent(), "config-", ".tmp");
        try {
            try (FileOutputStream out = new FileOutputStream(temp.toFile())) {
                out.write(ConfigJson.toJson(next).getBytes(StandardCharsets.UTF_8));
                out.getFD().sync();
            }
            Files.move(temp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}
