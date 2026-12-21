package ghidrarax.domain.value;

/** Validate unknown ranges before a value can enter the guest state. */
public final class Knowledge {
    private Knowledge() {}

    public static long mask(int width) {
        if (width < 1 || width > 64) {
            throw new IllegalArgumentException("Invalid bit width");
        }
        return -1L >>> (64 - width);
    }

    public static long interval(int start, int length, int width) {
        if (start < 0 || length < 1 || (long) start + length > width) {
            throw new IllegalArgumentException("Invalid unknown range");
        }
        return mask(length) << start;
    }
}
