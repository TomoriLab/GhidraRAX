package ghidrarax.domain.value;

/** Validate unknown ranges before a value can enter the guest state. */
public final class Knowledge {
    private Knowledge() {}

    public static long mask(int width) {
        return 0;
    }

    public static long interval(int start, int length, int width) {
        return 0;
    }
}
