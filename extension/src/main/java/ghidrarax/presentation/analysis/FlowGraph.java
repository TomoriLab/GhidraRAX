package ghidrarax.presentation.analysis;

import ghidrarax.application.analysis.FunctionReport.Edge;
import ghidrarax.application.analysis.FunctionReport.Instruction;
import ghidrarax.application.execution.Model.Step;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import javax.swing.JPanel;

/** Keep code order stable between runs. A solid edge is backed by a committed transition. */
final class FlowGraph extends JPanel {
    private static final long serialVersionUID=1L;
    private static final int ROW=42;
    private static final int LEFT=144;
    private record Link(long from,long to) {}
    private record Arc(int start,int end,int visits) {}
    private transient List<Instruction> rows=List.of();
    private final transient List<Arc> arcs=new ArrayList<>();

    FlowGraph() {
        setName("flowGraph");
        setFont(new Font(Font.MONOSPACED,Font.PLAIN,getFont().getSize()));
        getAccessibleContext().setAccessibleName("Control flow. Observed transitions are solid.");
    }

    private static int middle(int index) { return index*ROW+ROW/2; }

    String render(List<Instruction> instructions,List<Edge> edges,List<Step> steps) {
        rows=instructions;
        arcs.clear();
        var index=new HashMap<Long,Integer>();
        var seen=new HashMap<Link,Integer>();
        for (int i=0;i<rows.size();i++) {
            index.put(rows.get(i).address(),i);
        }
        for (Step step:steps) {
            seen.merge(new Link(step.input().pc(),step.change().nextPc()),1,Integer::sum);
        }
        StringBuilder text=new StringBuilder();
        for (Edge edge:edges) {
            int visits=seen.getOrDefault(new Link(edge.source(),edge.target()),0);
            text.append(String.format(Locale.ROOT,"%016x → %016x   %-16s   %s%n",
                edge.source(),edge.target(),edge.kind(),visits==0?"candidate":"observed ×"+visits));
            if (index.containsKey(edge.target())) {
                arcs.add(new Arc(middle(index.get(edge.source())),middle(index.get(edge.target())),visits));
            }
        }
        setPreferredSize(new Dimension(750,Math.max(ROW,rows.size()*ROW)));
        revalidate();
        repaint();
        return text.toString();
    }

    @Override protected void paintComponent(Graphics graphics) {
        super.paintComponent(graphics);
        var g=(Graphics2D)graphics.create();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING,RenderingHints.VALUE_ANTIALIAS_ON);
        Color ink=getForeground();
        Color accent=new Color(getBackground().getGreen()<128 ? 0xa7d5ab : 0x47724a);
        var tentative=new BasicStroke(1,BasicStroke.CAP_BUTT,BasicStroke.JOIN_ROUND,1,
            new float[]{4,4},0);
        int lane=0;
        for (Arc arc:arcs) {
            int y=arc.start()-6;
            int z=arc.end()+6;
            int x=LEFT-18-12*((lane++)%9);
            g.setColor(arc.visits()==0?ink:accent);
            g.setStroke(arc.visits()==0?tentative:new BasicStroke(2));
            g.drawPolyline(new int[]{LEFT,x,x,LEFT},new int[]{y,y,z,z},4);
            g.fillPolygon(new int[]{LEFT-8,LEFT-8,LEFT},new int[]{z-4,z+4,z},3);
        }
        g.setStroke(new BasicStroke(1));
        for (int i=0;i<rows.size();i++) {
            int y=middle(i);
            var node=rows.get(i);
            g.setColor(ink);
            g.drawRoundRect(LEFT,y-16,Math.max(550,getWidth()-LEFT-16),32,8,8);
            g.drawString(String.format(Locale.ROOT,"%016x   %s",node.address(),node.assembly()),LEFT+10,y+5);
        }
        g.dispose();
    }
}
