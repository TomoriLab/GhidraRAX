package ghidrarax.presentation.execution;

import static ghidrarax.application.execution.Model.*;
import static org.junit.jupiter.api.Assertions.*;

import java.awt.Component;
import java.awt.Container;
import java.util.ArrayList;
import java.util.List;
import javax.swing.AbstractButton;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;

public final class RunPanelTest {
    private static List<Component> tree(Container root) {
        List<Component> result = new ArrayList<>();
        for (Component child : root.getComponents()) {
            result.add(child);
            if (child instanceof Container parent) {
                result.addAll(tree(parent));
            }
        }
        return result;
    }

    @Test public void rendersOnlyCommittedSteps() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            List<String> commands = new ArrayList<>();
            RunPanel view = new RunPanel(commands::add);
            var before = new Input(4096,List.of(0,0,1,74),List.of(Cell.constant("W0",32,0x55)));
            var after = new Change(4100,"fixture","fold_xor",List.of(Cell.constant("W0",32,0x66)));
            var step = new Step(1,before,after);
            view.showRun(new Snapshot(17,1,4,"Paused",4100,List.of(step)));
            assertTrue(view.details().contains("fold_xor"),"show rule");
            assertTrue(view.details().contains("0x00000066"));
            for (Component item : tree(view)) {
                if (item instanceof AbstractButton button && button.getName()!=null) {
                    button.doClick(0);
                }
                if (item instanceof JTable table) {
                    assertFalse(table.isCellEditable(0,0));
                    assertEquals(1,table.getRowCount());
                    assertEquals(4,table.getColumnCount());
                    for (int i=0;i<4;i++) {
                        assertNotNull(table.getValueAt(0,i));
                    }
                }
            }
            assertTrue(commands.containsAll(List.of("run","step","reset","cancel","inspect")));
            var partial = new Cell("RAX",2,64,0x11223344,0xffff_ffffL,
                List.of(new Range(32,32,"missing_input")));
            var mixed = new Step(2,before,new Change(4104,"fixture","mask",List.of(partial)));
            view.showRun(new Snapshot(17,2,5,"Paused",4104,List.of(mixed)));
            assertTrue(view.details().contains("0x????????11223344"));
            var original = javax.swing.UIManager.getColor("Panel.background");
            try {
                javax.swing.UIManager.put("Panel.background",java.awt.Color.BLACK);
                var dark=new RunPanel(commands::add);
                assertEquals(java.awt.Color.BLACK,dark.getBackground());
            } finally {
                javax.swing.UIManager.put("Panel.background",original);
            }
            view.status("test");
            view.clear();
            assertTrue(view.details().isEmpty());
        });
    }
    @Test public void localSourceSelectionIsSeparateFromListing() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var commands=new ArrayList<String>();
            var panel=new RunPanel(commands::add);
            var input=new Input(32,List.of(116,4),List.of());
            var producer=new Step(11,input,new Change(32,"rust_port","compare",List.of()));
            var branch=new Step(12,input,new Change(38,"ghidra","jz",List.of()));
            var proof=new Note(12,11L,"ZF",true,List.of(),1,List.of("ZF"));
            var old=new Step(10,input,new Change(32,"ghidra","noop",List.of()));
            var sample=new Snapshot(3,12,2,"Paused",38,List.of(old,producer,branch),List.of(proof));
            panel.showRun(sample);
            var actions=tree(panel).stream().filter(AbstractButton.class::isInstance)
                .map(AbstractButton.class::cast).toList();
            var from=actions.stream().filter(b->"source".equals(b.getName())).findFirst();
            assertTrue(from.isPresent(),"source control");
            from.orElseThrow().doClick(0);
            assertTrue(panel.details().contains("compare"));
            assertTrue(commands.isEmpty());
            actions.stream().filter(b->"listing".equals(b.getName())).findFirst().orElseThrow().doClick(0);
            assertEquals(List.of("listing"),commands);
            assertFalse(from.orElseThrow().isEnabled());
            panel.showRun(new Snapshot(3,12,2,"Paused",38,List.of(branch),List.of(proof)));
            assertFalse(from.orElseThrow().isEnabled());
        });
    }

    @Test public void conditionUsesReadSetAndConfirmedProducer() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var panel=new RunPanel(command -> {});
            var input=new Input(32,List.of(116,4),List.of(Cell.constant("ZF",1,1),Cell.constant("PF",1,0)));
            var jump=new Step(2,input,new Change(38,"ghidra","jz",List.of()));
            for (boolean taken:List.of(true,false)) {
                var first=new Note(1,null,null,null,List.of(),1,List.of());
                var branch=new Note(2,taken?Long.valueOf(1):null,"ZF",taken,
                    List.of("RDI (manual)"),1,List.of("ZF"));
                panel.showRun(new Snapshot(3,2,2,"Paused",38,List.of(jump),List.of(first,branch)));
                assertTrue(panel.details().contains("Read    ZF"));
                assertFalse(panel.details().contains("PF"));
                assertTrue(panel.details().contains(taken?"from #1":"entry"));
                assertTrue(panel.details().contains("RDI (manual)"));
            }
        });
    }
}
