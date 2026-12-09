import java.io.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Preserves existing binary-XML chunks, typed attributes, string indices and styles. */
final class BinaryManifest {
    static final String ANDROID = "http://schemas.android.com/apk/res/android";
    final List<byte[]> chunks = new ArrayList<>();
    final List<String> strings = new ArrayList<>();
    final byte[] rootHeader;
    int poolIndex = -1, mapIndex = -1, appIndex = -1;
    String packageName, originalApplication;
    BinaryManifest(byte[] data) throws IOException {
        if (data.length < 8 || u16(data, 0) != 3 || u32(data, 4) != data.length) throw bad();
        int header = u16(data, 2);
        if (header < 8 || header > data.length) throw bad();
        rootHeader = Arrays.copyOf(data, header);
        for (int p = header; p < data.length;) {
            if (p > data.length - 8) throw bad();
            int size = u32(data, p + 4), h = u16(data, p + 2);
            if (size < h || h < 8 || size > data.length - p) throw bad();
            byte[] chunk = Arrays.copyOfRange(data, p, p + size);
            int type = u16(chunk, 0);
            if (type == 1) {
                if (poolIndex != -1) throw bad();
                poolIndex = chunks.size(); readPool(chunk);
            } else if (type == 0x180) { if (mapIndex != -1) throw bad(); mapIndex = chunks.size(); }
            chunks.add(chunk); p += size;
        }
        if (poolIndex < 0) throw bad();
        for (int i = 0; i < chunks.size(); i++) {
            byte[] chunk = chunks.get(i);
            if (u16(chunk, 0) != 0x102) continue;
            require(chunk, 0, 36);
            String tag = text(u32(chunk, 20));
            if (tag.equals("manifest")) packageName = attribute(chunk, "package", null);
            if (tag.equals("application")) {
                if (appIndex >= 0) throw bad();
                appIndex = i; originalApplication = attribute(chunk, "name", ANDROID);
            }
        }
        if (packageName == null || packageName.isEmpty() || appIndex < 0) throw new IOException("Manifest lacks package/application");
    }
    String application() {
        if (originalApplication == null || originalApplication.isEmpty()) return "android.app.Application";
        if (originalApplication.startsWith(".")) return packageName + originalApplication;
        return originalApplication.indexOf('.') < 0 ? packageName + "." + originalApplication : originalApplication;
    }
    String attribute(byte[] node, String name, String namespace) throws IOException {
        int start = 16 + u16(node, 24), size = u16(node, 26), count = u16(node, 28);
        if (size < 20) throw bad(); require(node, start, (long) size * count);
        for (int i = 0; i < count; i++) {
            int p = start + i * size, ns = u32(node, p);
            if (!text(u32(node, p + 4)).equals(name) || !(namespace == null ? ns == -1 : ns >= 0 && text(ns).equals(namespace))) continue;
            if ((node[p + 15] & 255) != 3) throw new IOException("Manifest package/Application name must be a literal string");
            return text(u32(node, p + 16));
        }
        return null;
    }
    byte[] replaceApplication(String application) throws IOException {
        int ns = add(ANDROID), value = add(application);
        byte[] node = chunks.get(appIndex).clone();
        int start = 16 + u16(node, 24), width = u16(node, 26), count = u16(node, 28), found = -1;
        for (int i = 0; i < count; i++) {
            int p = start + width * i;
            if (u32(node, p) >= 0 && text(u32(node, p)).equals(ANDROID) && text(u32(node, p + 4)).equals("name")) { found = i; break; }
        }
        byte[] map = mapIndex < 0 ? new byte[8] : chunks.get(mapIndex).clone();
        if (mapIndex < 0) { put16(map, 0, 0x180); put16(map, 2, 8); put32(map, 4, 8); }
        int name;
        if (found >= 0) name = u32(node, start + found * width + 4);
        else {
            // A dedicated index avoids changing any existing resource-map interpretation.
            name = strings.size(); strings.add("name");
            int insertion = 0;
            while (insertion < count) {
                int attrName = u32(node, start + insertion * width + 4), id = resourceId(map, attrName);
                if (id == 0 || Integer.compareUnsigned(id, 0x01010003) > 0) break;
                insertion++;
            }
            byte[] expanded = new byte[node.length + width];
            int at = start + insertion * width;
            System.arraycopy(node, 0, expanded, 0, at);
            System.arraycopy(node, at, expanded, at + width, node.length - at);
            node = expanded; put32(node, 4, node.length); put16(node, 28, count + 1);
            for (int offset : new int[]{30, 32, 34}) { int index = u16(node, offset); if (index > insertion) put16(node, offset, index + 1); }
            found = insertion;
        }
        if (map.length < 8 + 4 * (name + 1)) map = Arrays.copyOf(map, 8 + 4 * (name + 1));
        put32(map, 4, map.length); put32(map, 8 + name * 4, 0x01010003);
        int p = start + found * width;
        put32(node, p, ns); put32(node, p + 4, name); put32(node, p + 8, value);
        put16(node, p + 12, 8); node[p + 14] = 0; node[p + 15] = 3; put32(node, p + 16, value);
        List<byte[]> result = new ArrayList<>(chunks);
        result.set(appIndex, node); result.set(poolIndex, writePool(chunks.get(poolIndex)));
        if (mapIndex >= 0) result.set(mapIndex, map); else result.add(poolIndex + 1, map);
        boolean androidNamespace = false;
        for (byte[] chunk : result) {
            if (u16(chunk, 0) == 0x100 && chunk.length >= 24 && text(u32(chunk, 20)).equals(ANDROID)) androidNamespace = true;
        }
        if (!androidNamespace) {
            int prefix = add("android");
            byte[] begin = namespace(0x100, prefix, ns), end = namespace(0x101, prefix, ns);
            int first = 0;
            while (first < result.size() && u16(result.get(first), 0) != 0x102) first++;
            result.add(first, begin); result.add(end);
            result.set(poolIndex, writePool(chunks.get(poolIndex)));
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(); bytes.write(rootHeader);
        for (byte[] chunk : result) bytes.write(chunk);
        byte[] output = bytes.toByteArray(); put32(output, 4, output.length); return output;
    }
    static byte[] namespace(int type, int prefix, int uri) {
        byte[] chunk = new byte[24]; put16(chunk, 0, type); put16(chunk, 2, 16);
        put32(chunk, 4, chunk.length); put32(chunk, 12, -1); put32(chunk, 16, prefix); put32(chunk, 20, uri);
        return chunk;
    }
    static int resourceId(byte[] map, int index) { return index < 0 || index >= (map.length - 8) / 4 ? 0 : u32(map, 8 + index * 4); }
    int add(String value) { int i = strings.indexOf(value); if (i >= 0) return i; strings.add(value); return strings.size() - 1; }
    String text(int index) throws IOException { if (index < 0 || index >= strings.size()) throw bad(); return strings.get(index); }
    void readPool(byte[] pool) throws IOException {
        require(pool, 0, 28);
        int header = u16(pool, 2), count = u32(pool, 8), styles = u32(pool, 12), start = u32(pool, 20);
        if (count < 0 || styles < 0) throw bad(); require(pool, header, 4L * (count + (long) styles));
        boolean utf8 = (u32(pool, 16) & 0x100) != 0;
        for (int i = 0; i < count; i++) {
            int offset = u32(pool, header + i * 4); if (offset < 0 || start < 0 || (long) start + offset >= pool.length) throw bad();
            int[] cursor = {start + offset};
            int length = length(pool, cursor, utf8);
            if (utf8) length = length(pool, cursor, true);
            long bytes = utf8 ? length : length * 2L; require(pool, cursor[0], bytes + (utf8 ? 1 : 2));
            strings.add(new String(pool, cursor[0], (int) bytes, utf8 ? StandardCharsets.UTF_8 : StandardCharsets.UTF_16LE));
        }
    }
    byte[] writePool(byte[] original) throws IOException {
        int header = u16(original, 2), oldCount = u32(original, 8), styleCount = u32(original, 12), oldStyles = u32(original, 24);
        boolean utf8 = (u32(original, 16) & 0x100) != 0;
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        int[] offsets = new int[strings.size()];
        for (int i = 0; i < strings.size(); i++) {
            offsets[i] = data.size(); String string = strings.get(i);
            byte[] bytes = string.getBytes(utf8 ? StandardCharsets.UTF_8 : StandardCharsets.UTF_16LE);
            writeLength(data, string.length(), utf8);
            if (utf8) writeLength(data, bytes.length, true);
            data.write(bytes); data.write(0); if (!utf8) data.write(0);
        }
        while ((data.size() & 3) != 0) data.write(0);
        int start = header + 4 * (strings.size() + styleCount);
        byte[] styles = oldStyles == 0 ? new byte[0] : Arrays.copyOfRange(original, oldStyles, original.length);
        byte[] output = new byte[start + data.size() + styles.length];
        System.arraycopy(original, 0, output, 0, header);
        put32(output, 4, output.length); put32(output, 8, strings.size());
        put32(output, 16, u32(output, 16) & ~1); // Appending invalidates SORTED, not UTF8.
        put32(output, 20, start); put32(output, 24, oldStyles == 0 ? 0 : start + data.size());
        for (int i = 0; i < offsets.length; i++) put32(output, header + i * 4, offsets[i]);
        System.arraycopy(original, header + oldCount * 4, output, header + offsets.length * 4, styleCount * 4);
        System.arraycopy(data.toByteArray(), 0, output, start, data.size());
        System.arraycopy(styles, 0, output, start + data.size(), styles.length); return output;
    }
    static int length(byte[] data, int[] cursor, boolean utf8) throws IOException {
        require(data, cursor[0], utf8 ? 1 : 2);
        int first = utf8 ? data[cursor[0]++] & 255 : u16(data, cursor[0]);
        if (!utf8) cursor[0] += 2;
        int mask = utf8 ? 0x80 : 0x8000;
        if ((first & mask) == 0) return first;
        require(data, cursor[0], utf8 ? 1 : 2);
        int second = utf8 ? data[cursor[0]++] & 255 : u16(data, cursor[0]); if (!utf8) cursor[0] += 2;
        return ((first & (mask - 1)) << (utf8 ? 8 : 16)) | second;
    }
    static void writeLength(OutputStream out, int value, boolean utf8) throws IOException {
        if (utf8) {
            if (value > 0x7fff) throw new IOException("Manifest string is too long");
            if (value > 0x7f) out.write((value >>> 8) | 0x80); out.write(value & 255);
        } else {
            if (value > 0x7fff) AssetCrypt.little(out, (value >>> 16) | 0x8000, 2);
            AssetCrypt.little(out, value & 0xffff, 2);
        }
    }
    static void require(byte[] data, int offset, long count) throws IOException { if (offset < 0 || count < 0 || offset + count > data.length) throw bad(); }
    static IOException bad() { return new IOException("Malformed binary Android manifest"); }
    static int u16(byte[] b, int p) { return (b[p] & 255) | ((b[p + 1] & 255) << 8); }
    static int u32(byte[] b, int p) { return u16(b, p) | (u16(b, p + 2) << 16); }
    static void put16(byte[] b, int p, int value) { b[p] = (byte) value; b[p + 1] = (byte) (value >>> 8); }
    static void put32(byte[] b, int p, int value) { put16(b, p, value); put16(b, p + 2, value >>> 16); }
}
