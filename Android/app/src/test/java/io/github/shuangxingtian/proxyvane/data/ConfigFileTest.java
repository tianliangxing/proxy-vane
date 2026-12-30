package io.github.shuangxingtian.proxyvane.data;

import io.github.shuangxingtian.proxyvane.model.AppConfig;
import io.github.shuangxingtian.proxyvane.model.RuleAction;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.Assert.*;

public class ConfigFileTest {
    @Rule public TemporaryFolder root = new TemporaryFolder();

    @Test public void missingAndBrokenFilesAreDifferent() throws IOException {
        Path path = root.getRoot().toPath().resolve("config.json");
        ConfigFile file = new ConfigFile(path);
        assertThrows(IOException.class, () -> file.read(false));
        assertEquals(RuleAction.DIRECT, file.read(true).defaultAction);
        Files.write(path, new byte[]{'{'});
        assertThrows(IOException.class, () -> file.read(true));
        assertArrayEquals(new byte[]{'{'}, Files.readAllBytes(path));
    }

    @Test public void legacyBackupNeverCreatesAnEmptyProfile() throws IOException {
        Path path = root.getRoot().toPath().resolve("config.json");
        Path backup = path.resolveSibling("config.json.bak");
        Files.write(backup, new byte[]{42});
        assertThrows(IOException.class, () -> new ConfigFile(path).read(true));
        assertTrue(Files.notExists(path));
        assertArrayEquals(new byte[]{42}, Files.readAllBytes(backup));
    }

    @Test public void failedReplacementKeepsThePublishedSnapshot() throws IOException {
        Path path = root.getRoot().toPath().resolve("config.json");
        ConfigFile file = new ConfigFile(path);
        AppConfig previous = file.read(true);
        AppConfig next = file.update(previous, c -> c.defaultAction = RuleAction.BLOCK);
        assertEquals(RuleAction.DIRECT, previous.defaultAction);
        assertEquals(RuleAction.BLOCK, file.read(false).defaultAction);
        Files.delete(path);
        Files.createDirectory(path);
        assertThrows(IOException.class, () -> file.update(next, c -> c.defaultAction = RuleAction.DIRECT));
        assertEquals(RuleAction.BLOCK, next.defaultAction);
    }
}
