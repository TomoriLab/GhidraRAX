package ghidrarax.presentation.analysis;

import static org.junit.jupiter.api.Assertions.*;
import ghidrarax.application.analysis.FunctionReport;
import ghidrarax.application.analysis.FunctionReport.Edge;
import ghidrarax.application.analysis.FunctionReport.Instruction;
import ghidrarax.application.execution.Model.Change;
import ghidrarax.application.execution.Model.Input;
import ghidrarax.application.execution.Model.Step;
import java.awt.Color;
import java.awt.image.BufferedImage;
import java.util.List;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;

public final class FunctionPanelTest {
    @Test public void identifiesRepeatedEdgesInBothThemes() throws Exception {
        SwingUtilities.invokeAndWait(()->{
            var row=new Instruction(4200,"b .",List.of("goto 4200"));
            var loop=new Edge(4200,4200,"branch");
            var step=new Step(1,new Input(4200,List.of(),List.of()),
                new Change(4200,"ghidra","b",List.of()));
            var edges=List.of(loop,new Edge(4200,4204,"fallthrough"),new Edge(4200,4300,"call"));
            var nodes=List.of(row,new Instruction(4204,"ret",List.of()));
            var graph=new FlowGraph();
            var path=graph.render(nodes,edges,List.of(step,step));
            assertTrue(path.contains("observed ×2"));
            assertTrue(path.contains("candidate"));
            graph.setSize(700,120);
            for (Color color:List.of(Color.BLACK,Color.WHITE)) {
                graph.setBackground(color);
                var image=new BufferedImage(700,120,BufferedImage.TYPE_INT_RGB);
                var graphics=image.createGraphics();
                graph.paint(graphics);
                graphics.dispose();
                assertNotEquals(image.getRGB(0,0),image.getRGB(126,20));
            }
            var panel=new FunctionPanel();
            var report=new FunctionReport(2,"ram",4200,"name","void name()",nodes,edges,
                List.of(),List.of(),List.of(),List.of(),"","Partial · timeout");
            panel.overlay(2,"ram",List.of(step));
            panel.present(report,2,true);
            assertTrue(panel.flow().isEmpty(),"ignore cancelled report");
            panel.present(report,2,false);
            assertTrue(panel.flow().contains("observed ×1"));
            panel.overlay(1,"ram",List.of(step));
            assertFalse(panel.flow().contains("observed"));
            panel.overlay(2,"overlay",List.of(step));
            assertFalse(panel.flow().contains("observed"));
            panel.present(report,3,false);
            assertTrue(panel.flow().isEmpty());
            panel.clear();
        });
    }
}
