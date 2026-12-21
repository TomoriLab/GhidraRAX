package ghidrarax.domain.change;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** A review is bound to immutable evidence and can be claimed at most once. */
public final class ChangeSet<T,K,V> {
    private enum State { DRAFT, APPROVED, CLOSED }
    private final T origin;
    private final Map<K,V> proposed;
    private final boolean eligible;
    private final boolean needsReview;
    private State state=State.DRAFT;
    private Map<K,V> approved=Map.of();

    public ChangeSet(T origin,Map<K,V> proposed,boolean eligible,boolean needsReview) {
        this.origin=origin;
        this.proposed=Map.copyOf(proposed);
        this.eligible=eligible;
        this.needsReview=needsReview;
    }

    public synchronized boolean approve(T current,Map<K,V> displayed,Set<K> selected,Set<K> acknowledged) {
        if (state!=State.DRAFT || !eligible || !origin.equals(current) || !displayed.equals(proposed)
                || selected.isEmpty() || !proposed.keySet().containsAll(selected)
                || (needsReview && !acknowledged.containsAll(selected))) {
            reject();
            return false;
        }
        var subset=new LinkedHashMap<K,V>();
        selected.forEach(key->subset.put(key,proposed.get(key)));
        approved=Map.copyOf(subset);
        state=State.APPROVED;
        return true;
    }

    public synchronized Map<K,V> claim(T current) {
        boolean valid=state==State.APPROVED && origin.equals(current);
        state=State.CLOSED;
        return valid?approved:Map.of();
    }

    public synchronized void reject() {
        state=State.CLOSED;
        approved=Map.of();
    }
}
