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

    private static void layout(Container root) {
        root.doLayout();
        for (Component child:root.getComponents()) {
            if (child instanceof Container parent) {
                layout(parent);
            }
        }
    }

    private static AbstractButton find(RunPanel panel,String name) {
        return tree(panel).stream().filter(c->name.equals(c.getName()))
            .map(AbstractButton.class::cast).findFirst().orElseThrow();
    }

    @Test public void largeFontsPreserveAddressesAndTheRunState() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var defaults=javax.swing.UIManager.getDefaults();
            var original=new java.util.HashMap<Object,Object>();
            try {
                for (int size:List.of(12,18)) {
                    for (var key:new ArrayList<>(defaults.keySet())) {
                        if (defaults.get(key) instanceof java.awt.Font font) {
                            original.putIfAbsent(key,font);
                            defaults.put(key,font.deriveFont((float)size));
                        }
                    }
                    for (int width:List.of(720,1280)) {
                        var commands=new ArrayList<String>();
                        var panel=new RunPanel(commands::add);
                        var row=new Step(1,new Input(Long.MIN_VALUE,List.of(0xfe),List.of()),
                            new Change(-1L,"ghidra","jump",List.of()));
                        panel.setSize(width,520);
                        panel.showRun(new Snapshot(17,1,4,"Stopped(Complete)",-1L,List.of(row)));
                        layout(panel);
                        var table=tree(panel).stream().filter(JTable.class::isInstance).map(JTable.class::cast)
                            .findFirst().orElseThrow();
                        int required=table.getFontMetrics(table.getFont()).stringWidth("0x0000000000000000")+4;
                        assertTrue(table.getColumnModel().getColumn(1).getWidth()>=required,"full PC column");
                        for (String key:List.of("run","cancel","inspect","history","source","listing")) {
                            var button=find(panel,key);
                            assertTrue(button.getPreferredSize().width<=button.getWidth(),key+" clipped");
                            assertTrue(button.getX()+button.getWidth()<=button.getParent().getWidth(),key);
                        }
                        assertEquals("Rerun",find(panel,"run").getText());
                        find(panel,"run").doClick(0);
                        assertEquals(List.of("rerun"),commands);
                        panel.showRun(new Snapshot(18,0,5,"Stopped(MissingInput)",0,List.of()));
                        assertEquals("Edit inputs",find(panel,"run").getText());
                        find(panel,"run").doClick(0);
                        assertEquals(1,commands.size());
                    }
                }
            } finally {
                original.forEach(defaults::put);
            }
        });
    }

    @Test public void defaultCodeBrowserDockKeepsHistoryAndEvidenceVisible() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var panel=new RunPanel(command->{});
            var row=new Step(1,new Input(0x401000,List.of(0x90),List.of()),
                new Change(0x401001,"ghidra","nop",List.of()));
            var target=new Target(1,"program",5,"x86:LE:64:default","ram",0x401000,0x401001);
            panel.showRun(new Snapshot(1,1,1,"Stopped(Complete)",0x401001,List.of(row)));
            panel.summary("Program / Selection",target,List.of(),List.of(),150,0,64L<<20,1);
            for (int width:List.of(1436,720,1280)) {
                panel.setSize(width,width==720?520:166);
                layout(panel);
                var components=tree(panel);
                var table=(JTable)components.stream().filter(c->"steps".equals(c.getName())).findFirst().orElseThrow();
                var detail=components.stream().filter(c->"detail".equals(c.getName())).findFirst().orElseThrow();
                assertTrue(table.getParent().getHeight()>=table.getRowHeight(),"no visible step in default dock");
                assertTrue(detail.getParent().getHeight()>=detail.getFontMetrics(detail.getFont()).getHeight()*2+10,"evidence clipped");
                for (String key:List.of("run","cancel","apply","history","listing")) {
                    var control=find(panel,key);
                    var bounds=SwingUtilities.convertRectangle(control.getParent(),control.getBounds(),panel);
                    assertTrue(panel.contains(bounds.x+bounds.width-1,bounds.y+bounds.height-1),key);
                }
                var split=(javax.swing.JSplitPane)components.stream().filter(javax.swing.JSplitPane.class::isInstance)
                    .findFirst().orElseThrow();
                assertEquals(width==720?javax.swing.JSplitPane.VERTICAL_SPLIT:
                    javax.swing.JSplitPane.HORIZONTAL_SPLIT,split.getOrientation());
            }
        });
    }

    @Test public void shortcutsAndRegisterDeltasPreserveUncertainty() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var commands=new ArrayList<String>();
            var panel=new RunPanel(commands::add);
            var target=new Target(1,"synthetic",2,"x86:LE:64:default","ram",4096,4104);
            var unknown=new Cell("RAX",1,64,0,0,List.of(new Range(0,64,"missing_input")));
            var undefined=new Cell("RAX",2,64,0,0,List.of(new Range(0,64,"arch_undefined")));
            var stable=Cell.constant("RBX",64,12);
            var known=Cell.constant("RCX",64,0);
            var other=new Cell("RCX",2,64,0,0,List.of(new Range(0,64,"missing_input")));
            var memory=Cell.constant("ram@0000000070000000",64,0);
            panel.summary("example",target,List.of(unknown,stable,known),
                List.of(undefined,stable,other,Cell.constant("RDI",64,1),memory),44_000,128,64L<<20,100001);
            var components=tree(panel);
            var delta=(javax.swing.JTextArea)components.stream().filter(c->"registerDelta".equals(c.getName()))
                .findFirst().orElseThrow();
            assertTrue(delta.getText().contains("arch_undefined"));
            assertTrue(delta.getText().contains("RCX"));
            assertTrue(delta.getText().contains("untracked"));
            assertFalse(delta.getText().contains("RBX"));
            assertFalse(delta.getText().contains("ram@"));
            find(panel,"allRegisters").doClick(0);
            assertTrue(delta.getText().contains("RBX"));
            var input=(javax.swing.JTextField)components.stream().filter(c->"inputs".equals(c.getName()))
                .findFirst().orElseThrow();
            panel.setInputs("RAX=8");
            input.setText("RAX=99");
            input.getActionMap().get("restoreInputs").actionPerformed(null);
            assertEquals("RAX=8",panel.inputs());
            var step=new Step(1,new Input(4096,List.of(0x90),List.of()),
                new Change(4097,"ghidra","nop",List.of()));
            panel.showRun(new Snapshot(2,1,3,"Paused",4097,List.of(step)));
            var table=components.stream().filter(JTable.class::isInstance).map(JTable.class::cast)
                .findFirst().orElseThrow();
            table.getActionMap().get("listing").actionPerformed(null);
            table.setSize(640,150);
            for (int[] pair:List.of(new int[]{1,3},new int[]{2,3},new int[]{2,140})) {
                var mouse=new java.awt.event.MouseEvent(table,java.awt.event.MouseEvent.MOUSE_CLICKED,1,0,
                    8,pair[1],pair[0],false);
                for (var listener:table.getMouseListeners()) {
                    listener.mouseClicked(mouse);
                }
            }
            assertEquals(List.of("listing","listing"),commands);
            var history=find(panel,"history");
            history.getActionMap().get("toggleHistory").actionPerformed(null);
            assertFalse(history.isSelected());
        });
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
