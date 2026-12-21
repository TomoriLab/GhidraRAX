package ghidrarax.domain.session;

/** A selection is half-open and local to a single address space and program revision. */
public record ProgramRevision(String program, long revision, String language, String space,
        long start, long end) {
    public boolean contains(long offset) {
        return false;
    }
}
