package ghidrarax.domain.session;

/** A selection is half-open and local to a single address space and program revision. */
public record ProgramRevision(String program, long revision, String language, String space,
        long start, long end) {
    public ProgramRevision {
        if (program.isBlank() || space.isBlank() || Long.compareUnsigned(start, end) >= 0) {
            throw new IllegalArgumentException("Empty program, space or selection");
        }
        if (!language.equals("x86:LE:64:default") && !language.equals("AARCH64:LE:64:v8A")) {
            throw new IllegalArgumentException("Unsupported language "+language+". Select x86-64 or AArch64 LE.");
        }
    }

    public boolean contains(long offset) {
        return Long.compareUnsigned(offset, start) >= 0 && Long.compareUnsigned(offset, end) < 0;
    }
}
