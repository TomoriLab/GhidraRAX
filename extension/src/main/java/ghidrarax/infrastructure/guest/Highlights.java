package ghidrarax.infrastructure.guest;

import ghidra.app.services.MarkerService;
import ghidra.app.services.MarkerSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import java.awt.Color;

/** These markers live in the tool and cannot create a Program transaction or bookmark. */
public final class Highlights implements AutoCloseable {
    private final MarkerService service;
    private final Program program;
    private final AddressSpace space;
    private final MarkerSet pc;
    private final MarkerSet review;

    public Highlights(MarkerService service,Program program,String name,Color next,Color selected) {
        this.service=service;
        this.program=program;
        this.space=program.getAddressFactory().getAddressSpace(name);
        pc=service.createAreaMarker("GhidraRAX PC","Next instruction",program,90,true,true,true,next);
        review=service.createAreaMarker("GhidraRAX review","Selected execution step",program,91,true,true,true,selected);
    }

    public void current(long offset) {
        pc.clearAll();
        pc.add(space.getAddress(offset));
    }

    public void selected(long offset) {
        review.clearAll();
        review.add(space.getAddress(offset));
    }

    public void reset() {review.clearAll();}

    @Override public void close() {
        service.removeMarker(pc,program);
        service.removeMarker(review,program);
    }
}
