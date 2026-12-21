package ghidrarax.application.process;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

/** Guest path names refer only to the Program's imported FileBytes, never to host paths. */
public record GuestOptions(String files,String arguments,String environment,String input,long seed) {
    public record Source(int index,String path) {}

    public List<Source> tree(int fileCount) {
        var tree=new ArrayList<Source>();
        var names=new HashSet<String>();
        for (String line:files.lines().map(String::strip).filter(s->!s.isBlank()).toList()) {
            var fields=line.split("\\s+",2);
            if (fields.length!=2) {
                throw new IllegalArgumentException("Use file index followed by a guest path");
            }
            int index=Integer.parseInt(fields[0]);
            if (index<0 || index>=fileCount) {
                throw new IllegalArgumentException("Invalid file index "+index);
            }
            var name=fields[1];
            if (!name.startsWith("/") || name.contains("/../") || !names.add(name)) {
                throw new IllegalArgumentException("Use unique absolute guest paths");
            }
            tree.add(new Source(index,name));
        }
        if (tree.isEmpty()) {
            throw new IllegalArgumentException("Map an executable first");
        }
        return List.copyOf(tree);
    }

    public static int length(long size) {
        if (size<=0 || size>(128L<<20)) {
            throw new IllegalArgumentException("Expected 1 byte to 128 MiB per guest file");
        }
        return (int)size;
    }

    public static boolean sameBytes(List<Integer> expected,byte[] current,int count) {
        if (count!=expected.size()) {
            return false;
        }
        for (int i=0;i<count;++i) {
            if (Byte.toUnsignedInt(current[i])!=expected.get(i)) {
                return false;
            }
        }
        return true;
    }
}
