package io.github.aakashsiwach.cryptoshift.core.internal;

import java.io.IOException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Helpers for storing key material with owner-only permissions. Internal API.
 */
public final class SecureFiles {

    private SecureFiles() {
    }

    public static boolean isPosix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    /** Creates the directory (and parents) as {@code rwx------} on POSIX systems if it does not exist. */
    public static void createPrivateDirectory(Path directory) throws IOException {
        if (Files.exists(directory) && !Files.isDirectory(directory)) {
            throw new IOException("Key store path is not a directory: " + directory);
        }
        if (!isPosix()) {
            throw new IOException("The built-in file key store requires POSIX permissions; use a custom key provider on this platform");
        }
        if (!Files.exists(directory)) {
            Files.createDirectories(directory,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        }
        var permissions = Files.getPosixFilePermissions(directory);
        var ownerOnly = PosixFilePermissions.fromString("rwx------");
        if (!permissions.equals(ownerOnly)) {
            throw new IOException("Key store directory must have permissions rwx------: " + directory
                    + " (actual " + PosixFilePermissions.toString(permissions) + ")");
        }
    }

    /** Reject existing key files whose permissions are broader than owner read/write. */
    public static void verifyPrivateFile(Path file) throws IOException {
        if (!isPosix()) {
            throw new IOException("The built-in file key store requires POSIX permissions");
        }
        if (!Files.isRegularFile(file)) {
            throw new IOException("Key store entry is not a regular file: " + file);
        }
        var permissions = Files.getPosixFilePermissions(file);
        var ownerOnly = PosixFilePermissions.fromString("rw-------");
        if (!permissions.equals(ownerOnly)) {
            throw new IOException("Key file must have permissions rw-------: " + file
                    + " (actual " + PosixFilePermissions.toString(permissions) + ")");
        }
    }

    /**
     * Creates a new file as {@code rw-------} on POSIX systems before writing, so the content is
     * never readable by other users, even briefly. Fails if the file already exists.
     */
    public static void writeNewPrivateFile(Path file, byte[] content) throws IOException {
        if (isPosix()) {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } else {
            Files.createFile(file);
        }
        try {
            Files.write(file, content, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
        } catch (IOException e) {
            Files.deleteIfExists(file);
            throw e;
        }
    }
}
