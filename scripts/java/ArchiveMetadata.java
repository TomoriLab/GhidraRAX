import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/** Compare fixture metadata with the JDK readers without loading any archived classes. */
public final class ArchiveMetadata {
    private static final class UniqueProperties extends Properties {
        private static final long serialVersionUID = 1L;

        @Override
        public synchronized Object put(Object key, Object value) {
            if (containsKey(key)) {
                throw new IllegalArgumentException("duplicate property: " + key);
            }
            return super.put(key, value);
        }
    }

    private static void expect(String field, String expected, String actual) {
        if (!expected.equals(actual)) {
            throw new IllegalArgumentException(
                field + ": expected " + expected + ", got " + actual);
        }
    }

    public static void main(String[] args) throws Exception {
        Properties properties = new UniqueProperties();
        try (InputStream input = Files.newInputStream(Path.of(args[0]))) {
            properties.load(input);
        }
        expect("extension version", args[2], properties.getProperty("version"));

        try (JarFile jar = new JarFile(Path.of(args[1]).toFile())) {
            Manifest manifest = jar.getManifest();
            if (manifest == null) {
                throw new IllegalArgumentException("missing JAR manifest");
            }
            // Per-entry attributes do not identify the build of the whole archive.
            for (int i = 3; i < args.length; i += 2) {
                expect(args[i], args[i + 1], manifest.getMainAttributes().getValue(args[i]));
            }
        }
    }
}
