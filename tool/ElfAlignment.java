import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

final class ElfAlignment {
    static final long PAGE = 16384;
    record Segment(long type, long flags, long offset, long address, long size, long alignment) {}
    static List<String> problems(byte[] bytes) throws IOException {
        List<String> problems = new ArrayList<>();
        if (bytes.length < 52 || bytes[0] != 127 || bytes[1] != 'E' || bytes[2] != 'L' || bytes[3] != 'F') throw new IOException("Invalid ELF header");
        if (bytes[5] != 1) throw new IOException("Unsupported ELF byte order");
        ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        boolean wide = bytes[4] == 2;
        if (!wide && bytes[4] != 1 || wide && bytes.length < 64) throw new IOException("Invalid ELF class/header");
        long table = wide ? b.getLong(32) : Integer.toUnsignedLong(b.getInt(28));
        int width = Short.toUnsignedInt(b.getShort(wide ? 54 : 42));
        int count = Short.toUnsignedInt(b.getShort(wide ? 56 : 44));
        if (width < (wide ? 56 : 32) || table < 0 || table > bytes.length || (long) width * count > bytes.length - table) throw new IOException("Invalid ELF program headers");
        List<Segment> loads = new ArrayList<>(), relros = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            int p = (int) (table + (long) i * width);
            long type = Integer.toUnsignedLong(b.getInt(p));
            if (type != 1 && type != 0x6474e552L) continue;
            long flags = Integer.toUnsignedLong(b.getInt(p + (wide ? 4 : 24)));
            long off = wide ? b.getLong(p + 8) : Integer.toUnsignedLong(b.getInt(p + 4));
            long va = wide ? b.getLong(p + 16) : Integer.toUnsignedLong(b.getInt(p + 8));
            long size = wide ? b.getLong(p + 40) : Integer.toUnsignedLong(b.getInt(p + 20));
            long align = wide ? b.getLong(p + 48) : Integer.toUnsignedLong(b.getInt(p + 28));
            if (off < 0 || va < 0 || size < 0 || va > Long.MAX_VALUE - size) throw new IOException("Invalid ELF segment range");
            Segment s = new Segment(type, flags, off, va, size, align);
            if (type == 1) {
                loads.add(s);
                if (align < PAGE || (va - off) % PAGE != 0) problems.add("LOAD not 16KB aligned: vaddr=0x" + Long.toHexString(va));
            } else relros.add(s);
        }
        for (Segment r : relros) {
            long end = r.address + r.size;
            if (end % PAGE == 0) continue;
            long rounded = end + (PAGE - end % PAGE);
            for (Segment l : loads) {
                if ((l.flags & 2) != 0 && l.address < rounded && l.address + l.size > end) {
                    problems.add("RELRO trailing writable bytes share 16KB page: end=0x" + Long.toHexString(end));
                    break;
                }
            }
        }
        return problems;
    }
}
