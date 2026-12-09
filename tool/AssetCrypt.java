import java.io.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.*;
import java.util.regex.*;
import java.util.zip.*;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import com.android.apksig.ApkSigner;
import org.jf.dexlib2.*;
import org.jf.dexlib2.dexbacked.*;
import org.jf.dexlib2.iface.*;
import org.jf.dexlib2.iface.instruction.*;
import org.jf.dexlib2.iface.reference.*;

/** Java 17 command-line APK assets encryption and Application injection. */
public final class AssetCrypt {
    static final SecureRandom RANDOM = new SecureRandom();
    static final String BOOT = "assetcrypt/template/Boot", BRIDGE = "assetcrypt/template/Bridge";
    static final String CATALOG = "ac/catalog.bin", KEY_MARKER = "AC_KEY_MARKER_0123456789ABCDEF01";
    static final String PAD_MARKER = "AC_PAD_MARKER_0123456789ABCDEF01";
    static final Set<String> SUPPORTED = Set.of("arm64-v8a", "armeabi-v7a");
    static final Pattern DEX = Pattern.compile("classes(?:([2-9][0-9]*|1[0-9]+))?\\.dex");
    static final String USAGE = "Usage: java -jar assetcrypt.jar inspect input.apk\n"
        + "       java -jar assetcrypt.jar encrypt input.apk output.apk --ks path --alias alias --storepass-env ENV [--keypass-env ENV]";

    public static void main(String[] args) {
        try {
            if (args.length == 2 && args[0].equals("inspect")) inspect(Path.of(args[1]));
            else if (args.length >= 3 && args[0].equals("encrypt")) encrypt(args);
            else throw new IllegalArgumentException(USAGE);
        } catch (Exception e) {
            String message = e.getMessage();
            System.err.println("AssetCrypt: " + (message == null ? e.getClass().getSimpleName() : message));
            System.exit(1);
        }
    }

    static final class Input implements AutoCloseable {
        final ZipFile zip;
        final LinkedHashMap<String, ZipEntry> entries = new LinkedHashMap<>();
        final List<String> assets = new ArrayList<>(), dexNames = new ArrayList<>();
        final SortedSet<String> abis = new TreeSet<>(), callers = new TreeSet<>();
        final Map<String, ClassDef> classes = new HashMap<>();
        final BinaryManifest manifest;
        int maxDex;
        Input(Path path) throws IOException {
            zip = new ZipFile(path.toFile());
            try {
                for (ZipEntry e : Collections.list(zip.entries())) {
                    String name = e.getName();
                    if (entries.putIfAbsent(name, e) != null) throw new IOException("Duplicate APK entry");
                    if (name.startsWith("assets/") && !e.isDirectory()) assets.add(name);
                    if (name.startsWith("lib/") && name.endsWith(".so")) {
                        String[] segments = name.split("/");
                        if (segments.length == 3) abis.add(segments[1]);
                    }
                    Matcher m = DEX.matcher(name);
                    if (!m.matches()) continue;
                    dexNames.add(name);
                    maxDex = Math.max(maxDex, m.group(1) == null ? 1 : Integer.parseInt(m.group(1)));
                    DexBackedDexFile dex = new DexBackedDexFile(null, bytes(name));
                    for (ClassDef cls : dex.getClasses()) {
                        if (classes.putIfAbsent(cls.getType(), cls) != null) throw new IOException("Duplicate DEX class");
                        for (Method method : cls.getMethods()) scanCaller(cls, method, callers);
                    }
                }
                if (!entries.containsKey("AndroidManifest.xml")) throw new IOException("Missing AndroidManifest.xml");
                if (dexNames.isEmpty()) throw new IOException("APK has no classes DEX");
                manifest = new BinaryManifest(bytes("AndroidManifest.xml"));
            } catch (IOException | RuntimeException e) {
                zip.close(); throw e;
            }
        }
        byte[] bytes(String name) throws IOException {
            ZipEntry entry = entries.get(name);
            if (entry == null) throw new IOException("Missing APK entry");
            try (InputStream in = zip.getInputStream(entry)) { return in.readAllBytes(); }
        }
        public void close() throws IOException { zip.close(); }
    }

    static void scanCaller(ClassDef cls, Method method, Set<String> callers) {
        if (method.getImplementation() == null) return;
        for (Instruction instruction : method.getImplementation().getInstructions()) {
            if (!(instruction instanceof ReferenceInstruction ref) || !(ref.getReference() instanceof MethodReference target)) continue;
            boolean direct = target.getDefiningClass().equals("Landroid/content/res/AssetManager;")
                && Set.of("open", "openFd", "list").contains(target.getName());
            if (direct) {
                callers.add(dotted(cls.getType()) + "#" + method.getName()); break;
            }
        }
    }

    static void inspect(Path path) throws IOException {
        try (Input input = new Input(path)) {
            System.out.println("Application: " + input.manifest.application());
            System.out.println("Package: " + input.manifest.packageName);
            System.out.println("DEX: " + String.join(", ", input.dexNames));
            System.out.println("Native ABIs: " + (input.abis.isEmpty() ? "none (both ARM runtimes would be added)" : input.abis));
            long total = 0;
            for (String name : input.assets) {
                long size = input.entries.get(name).getSize(); total += size;
                System.out.println("Asset: " + name.substring(7) + " (" + size + " bytes)");
            }
            System.out.println("Assets: " + input.assets.size() + ", " + total + " bytes");
            System.out.println("Scoped direct callers: " + input.callers.size());
            for (String caller : input.callers) System.out.println("Caller: " + caller);
            auditNative(input);
            System.out.println("Target boundary: ARM64/ARMv7, Android API 29-35; native/direct WebView reads, reflection-only and dynamic DEX callers are not intercepted.");
            System.out.println("Pine native rebuilt from pinned 0.3.0 source with 16KB LOAD/RELRO and runtime-page protection; original libraries may remain incompatible. 16KB runtime and Android17 are not verified.");
        }
    }

    static void auditNative(Input input) throws IOException {
        for (String name : input.entries.keySet()) {
            if (!(name.startsWith("lib/arm64-v8a/") || name.startsWith("lib/x86_64/")) || !name.endsWith(".so")) continue;
            for (String problem : ElfAlignment.problems(input.bytes(name))) System.out.println("16KB incompatible: " + name + ": " + problem);
        }
    }
    static void encrypt(String[] args) throws Exception {
        Map<String, String> options = new HashMap<>();
        Set<String> allowed = Set.of("--ks", "--alias", "--storepass-env", "--keypass-env");
        for (int i = 3; i < args.length; i += 2) {
            if (i + 1 == args.length || !allowed.contains(args[i]) || options.putIfAbsent(args[i], args[i + 1]) != null)
                throw new IllegalArgumentException(USAGE);
        }
        for (String required : List.of("--ks", "--alias", "--storepass-env"))
            if (!options.containsKey(required)) throw new IllegalArgumentException("Missing " + required);
        Path source = Path.of(args[1]).toAbsolutePath().normalize(), output = Path.of(args[2]).toAbsolutePath().normalize();
        if (source.equals(output) || (Files.exists(output) && Files.isSameFile(source, output)))
            throw new IOException("Input and output must differ");
        if (Files.exists(output)) throw new IOException("Output already exists");
        Path parent = output.getParent();
        if (!Files.isDirectory(parent)) throw new IOException("Output directory does not exist");
        ApkSigner.SignerConfig signer = signer(options);
        Path unsigned = null, signed = null;
        try (Input input = new Input(source)) {
            validateApplication(input);
            for (String type : input.classes.keySet())
                if (type.startsWith("Ltop/canyie/pine/")) throw new IOException("Existing Pine runtime collision");
            if (!SUPPORTED.containsAll(input.abis)) throw new IOException("Unsupported original native ABI; only arm64-v8a and armeabi-v7a are supported");
            if (input.assets.isEmpty()) throw new IOException("APK has no assets to encrypt");
            long catalogSize = 4;
            for (String name : input.assets) {
                int nameBytes = name.substring(7).getBytes(StandardCharsets.UTF_8).length;
                long size = input.entries.get(name).getSize();
                if (nameBytes == 0 || nameBytes > 65535 || name.indexOf('\0') >= 0 || size < 0 || size > Integer.MAX_VALUE - 40L)
                    throw new IOException("Asset exceeds native runtime name/size limits");
                catalogSize += 4L + nameBytes + 4 + 33 + 8 + 32;
                if (catalogSize > 64L * 1024 * 1024) throw new IOException("Catalog exceeds native runtime size limit");
            }
            SortedSet<String> abis = input.abis.isEmpty() ? new TreeSet<>(SUPPORTED) : input.abis;
            String newBoot = randomClass(BOOT), newBridge = randomClass(BRIDGE);
            while (input.classes.containsKey("L" + newBoot + ";")) newBoot = randomClass(BOOT);
            while (input.classes.containsKey("L" + newBridge + ";")) newBridge = randomClass(BRIDGE);
            String bootLib = "b" + token(23), pineLib = "p" + token(23);
            Map<String, String> nativeNames = new LinkedHashMap<>();
            Set<String> chosenMethods = new HashSet<>(List.of("start", "read", "names", "descriptor", "initialize", "member"));
            for (String name : List.of("start", "read", "names", "descriptor", "initialize", "member")) {
                String replacement;
                do { replacement = token(name.length()); } while (!chosenMethods.add(replacement));
                nativeNames.put(name, replacement);
            }
            byte[] runtime = RuntimeDex.rewrite(resource("runtime.dex"), input, newBoot, newBridge, bootLib, pineLib, nativeNames);
            String catalog = randomPath(CATALOG.length());
            while (input.entries.containsKey("assets/" + catalog)) catalog = randomPath(CATALOG.length());
            byte[] key = randomBytes(32);
            Map<String, byte[]> additions = new LinkedHashMap<>();
            addNotices(additions);
            additions.put("AndroidManifest.xml", input.manifest.replaceApplication(newBoot.replace('/', '.')));
            if (input.maxDex == Integer.MAX_VALUE) throw new IOException("DEX index exhausted");
            additions.put("classes" + (input.maxDex + 1) + ".dex", runtime);
            for (String abi : abis) {
                byte[] nativeBytes = resource("runtime-" + abi + ".so");
                for (Map.Entry<String, String> method : nativeNames.entrySet())
                    patch(nativeBytes, ("\0" + method.getKey() + "\0").getBytes(StandardCharsets.US_ASCII),
                        ("\0" + method.getValue() + "\0").getBytes(StandardCharsets.US_ASCII));
                byte[] mask = randomBytes(32), share = new byte[32];
                for (int i = 0; i < share.length; i++) share[i] = (byte) (key[i] ^ mask[i]);
                patch(nativeBytes, KEY_MARKER.getBytes(StandardCharsets.US_ASCII), share);
                patch(nativeBytes, PAD_MARKER.getBytes(StandardCharsets.US_ASCII), mask);
                Arrays.fill(share, (byte) 0);
                Arrays.fill(mask, (byte) 0);
                patch(nativeBytes, BOOT.getBytes(StandardCharsets.US_ASCII), newBoot.getBytes(StandardCharsets.US_ASCII));
                patch(nativeBytes, BRIDGE.getBytes(StandardCharsets.US_ASCII), newBridge.getBytes(StandardCharsets.US_ASCII));
                patch(nativeBytes, CATALOG.getBytes(StandardCharsets.US_ASCII), catalog.getBytes(StandardCharsets.US_ASCII));
                additions.put("lib/" + abi + "/lib" + bootLib + ".so", nativeBytes);
                additions.put("lib/" + abi + "/lib" + pineLib + ".so", resource("pine-" + abi + ".so"));
            }
            for (String name : additions.keySet()) {
                if (!name.equals("AndroidManifest.xml") && input.entries.containsKey(name))
                    throw new IOException("Injected resource collides with original APK entry");
            }
            unsigned = Files.createTempFile(parent, ".assetcrypt-", ".unsigned.apk");
            signed = Files.createTempFile(parent, ".assetcrypt-", ".signed.apk");
            try (AlignedZip zip = new AlignedZip(unsigned)) {
                for (Map.Entry<String, ZipEntry> entry : input.entries.entrySet()) {
                    String name = entry.getKey();
                    if (name.startsWith("assets/") || signature(name) || additions.containsKey(name)) continue;
                    zip.put(name, input.bytes(name));
                }
                ByteArrayOutputStream catalogBytes = new ByteArrayOutputStream();
                little(catalogBytes, input.assets.size(), 4);
                Set<String> used = new HashSet<>(input.entries.keySet()); used.add("assets/" + catalog);
                for (String name : input.assets) {
                    byte[] plain = input.bytes(name), resourceKey = randomBytes(32);
                    String physical;
                    do { physical = token(2) + "/" + token(30); } while (!used.add("assets/" + physical));
                    zip.put("assets/" + physical, seal(resourceKey, physical, plain));
                    string(catalogBytes, name.substring(7)); string(catalogBytes, physical);
                    little(catalogBytes, plain.length, 8); catalogBytes.write(resourceKey);
                    Arrays.fill(resourceKey, (byte) 0); Arrays.fill(plain, (byte) 0);
                }
                zip.put("assets/" + catalog, seal(key, catalog, catalogBytes.toByteArray()));
                Arrays.fill(key, (byte) 0);
                for (Map.Entry<String, byte[]> entry : additions.entrySet()) zip.put(entry.getKey(), entry.getValue());
            }
            new ApkSigner.Builder(List.of(signer)).setInputApk(unsigned.toFile()).setOutputApk(signed.toFile())
                .setV1SigningEnabled(true).setV2SigningEnabled(true).setV3SigningEnabled(true).setV4SigningEnabled(false)
                .setOtherSignersSignaturesPreserved(false).setCreatedBy("AssetCrypt").build().sign();
            try (ZipFile result = new ZipFile(signed.toFile())) {
                for (String name : input.dexNames) {
                    ZipEntry entry = result.getEntry(name);
                    if (entry == null) throw new IOException("Original DEX preservation failed");
                    try (InputStream in = result.getInputStream(entry)) {
                        if (!Arrays.equals(input.bytes(name), in.readAllBytes())) throw new IOException("Original DEX preservation failed");
                    }
                }
            }
            Files.move(signed, output, StandardCopyOption.ATOMIC_MOVE); signed = null;
            System.out.println("Encrypted and signed APK: " + output);
            System.out.println("Application: " + newBoot.replace('/', '.'));
            System.out.println("Original DEX bytes retained; added runtime DEX; assets encrypted independently. No external key or name mapping exported.");
            System.out.println("Boundary: direct DEX AssetManager callers only; native/direct WebView, reflection-only and dynamic DEX paths are outside coverage.");
            auditNative(input);
            System.out.println("Pine native rebuilt with 16KB LOAD/RELRO; no 16KB runtime or Android17 verification. Original libraries are unchanged; see incompatibilities above.");
        } finally {
            if (unsigned != null) Files.deleteIfExists(unsigned);
            if (signed != null) Files.deleteIfExists(signed);
        }
    }

    static void validateApplication(Input input) throws IOException {
        String app = input.manifest.application();
        ClassDef cls = input.classes.get("L" + app.replace('.', '/') + ";");
        if (cls == null) {
            if (!app.equals("android.app.Application")) throw new IOException("Original Application definition is unavailable");
            return;
        }
        if ((cls.getAccessFlags() & (AccessFlags.FINAL.getValue() | AccessFlags.INTERFACE.getValue() | AccessFlags.ABSTRACT.getValue())) != 0)
            throw new IOException("Original Application cannot be subclassed");
        if ((cls.getAccessFlags() & AccessFlags.PUBLIC.getValue()) == 0)
            throw new IOException("Original Application class is inaccessible");
        Set<String> visited = new HashSet<>();
        for (ClassDef ancestor = cls; ancestor != null && visited.add(ancestor.getType()); ancestor = input.classes.get(ancestor.getSuperclass())) {
            for (Method method : ancestor.getVirtualMethods()) {
                if (method.getName().equals("attachBaseContext") && method.getParameterTypes().equals(List.of("Landroid/content/Context;"))
                        && (method.getAccessFlags() & AccessFlags.FINAL.getValue()) != 0)
                    throw new IOException("Original Application has final attachBaseContext");
            }
        }
        for (Method method : cls.getDirectMethods()) {
            if (!method.getName().equals("<init>") || !method.getParameterTypes().isEmpty()) continue;
            if ((method.getAccessFlags() & (AccessFlags.PUBLIC.getValue() | AccessFlags.PROTECTED.getValue())) != 0) return;
            throw new IOException("Original Application no-argument constructor is inaccessible");
        }
        throw new IOException("Original Application has no no-argument constructor");
    }

    static ApkSigner.SignerConfig signer(Map<String, String> options) throws Exception {
        char[] storePass = password(options.get("--storepass-env"));
        char[] keyPass = options.containsKey("--keypass-env") ? password(options.get("--keypass-env")) : storePass.clone();
        try {
            KeyStore store = KeyStore.getInstance(new File(options.get("--ks")), storePass);
            String alias = options.get("--alias");
            Key key = store.getKey(alias, keyPass);
            java.security.cert.Certificate[] chain = store.getCertificateChain(alias);
            if (!(key instanceof PrivateKey) || chain == null || chain.length == 0) throw new IOException("Keystore alias has no signing key/certificate chain");
            List<X509Certificate> certificates = new ArrayList<>();
            for (java.security.cert.Certificate certificate : chain) {
                if (!(certificate instanceof X509Certificate)) throw new IOException("Signing certificate is not X.509");
                certificates.add((X509Certificate) certificate);
            }
            return new ApkSigner.SignerConfig.Builder("ASSETCRYPT", (PrivateKey) key, certificates).build();
        } finally { Arrays.fill(storePass, '\0'); Arrays.fill(keyPass, '\0'); }
    }
    static char[] password(String variable) throws IOException {
        String value = System.getenv(variable);
        if (value == null) throw new IOException("Required password environment variable is unset");
        return value.toCharArray();
    }
    static boolean signature(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        return upper.startsWith("META-INF/") && (upper.endsWith(".SF") || upper.endsWith(".RSA") || upper.endsWith(".DSA")
            || upper.endsWith(".EC") || upper.equals("META-INF/MANIFEST.MF") || upper.startsWith("META-INF/SIG-"));
    }
    static byte[] resource(String name) throws IOException {
        try (InputStream in = AssetCrypt.class.getResourceAsStream("/" + name)) {
            if (in == null) throw new IOException("JAR is missing runtime resource " + name);
            return in.readAllBytes();
        }
    }
    static void addNotices(Map<String, byte[]> entries) throws Exception {
        try (InputStream notice = AssetCrypt.class.getResourceAsStream("/THIRD-PARTY-NOTICES.txt")) {
            if (notice != null) entries.put("META-INF/ASSETCRYPT-NOTICE.txt", notice.readAllBytes());
        }
        Path location = Path.of(AssetCrypt.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        if (Files.isRegularFile(location)) {
            try (ZipFile jar = new ZipFile(location.toFile())) {
                for (ZipEntry entry : Collections.list(jar.entries())) {
                    if (!entry.isDirectory() && entry.getName().startsWith("licenses/")) {
                        try (InputStream in = jar.getInputStream(entry)) {
                            entries.put("META-INF/ASSETCRYPT-" + entry.getName(), in.readAllBytes());
                        }
                    }
                }
            }
        }
    }
    static String dotted(String type) { return type.substring(1, type.length() - 1).replace('/', '.'); }
    static String token(int length) {
        StringBuilder text = new StringBuilder(length);
        for (int i = 0; i < length; i++) text.append((char) ('a' + RANDOM.nextInt(26)));
        return text.toString();
    }
    static String randomClass(String template) {
        StringBuilder result = new StringBuilder();
        for (String component : template.split("/")) { if (result.length() != 0) result.append('/'); result.append(token(component.length())); }
        return result.toString();
    }
    static String randomPath(int length) { return token(2) + "/" + token(length - 3); }
    static byte[] randomBytes(int length) { byte[] bytes = new byte[length]; RANDOM.nextBytes(bytes); return bytes; }
    static void patch(byte[] bytes, byte[] marker, byte[] replacement) throws IOException {
        if (marker.length != replacement.length) throw new IOException("Runtime marker length mismatch");
        int found = 0;
        for (int i = 0; i <= bytes.length - marker.length; i++) {
            boolean matches = true;
            for (int j = 0; j < marker.length; j++) if (bytes[i + j] != marker[j]) { matches = false; break; }
            if (matches) { System.arraycopy(replacement, 0, bytes, i, replacement.length); found++; i += marker.length - 1; }
        }
        if (found != 1) throw new IOException("Expected exactly one native runtime marker");
    }
    static void little(OutputStream out, long value, int count) throws IOException {
        for (int i = 0; i < count; i++) out.write((int) (value >>> (8 * i)) & 255);
    }
    static void string(OutputStream out, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8); little(out, bytes.length, 4); out.write(bytes);
    }
    static byte[] seal(byte[] key, String path, byte[] plaintext) throws GeneralSecurityException {
        byte[] nonce = randomBytes(24), subkey = hchacha(key, nonce), shortNonce = new byte[12];
        System.arraycopy(nonce, 16, shortNonce, 4, 8);
        Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(subkey, "ChaCha20"), new IvParameterSpec(shortNonce));
        cipher.updateAAD(path.getBytes(StandardCharsets.UTF_8));
        byte[] encrypted = cipher.doFinal(plaintext), result = new byte[24 + encrypted.length];
        System.arraycopy(nonce, 0, result, 0, 24);
        System.arraycopy(encrypted, encrypted.length - 16, result, 24, 16);
        System.arraycopy(encrypted, 0, result, 40, encrypted.length - 16);
        Arrays.fill(subkey, (byte) 0); return result;
    }
    static byte[] hchacha(byte[] key, byte[] nonce) {
        int[] state = new int[16];
        state[0] = 0x61707865; state[1] = 0x3320646e; state[2] = 0x79622d32; state[3] = 0x6b206574;
        ByteBuffer k = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN), n = ByteBuffer.wrap(nonce).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < 8; i++) state[4 + i] = k.getInt();
        for (int i = 0; i < 4; i++) state[12 + i] = n.getInt();
        for (int i = 0; i < 10; i++) {
            quarter(state, 0, 4, 8, 12); quarter(state, 1, 5, 9, 13); quarter(state, 2, 6, 10, 14); quarter(state, 3, 7, 11, 15);
            quarter(state, 0, 5, 10, 15); quarter(state, 1, 6, 11, 12); quarter(state, 2, 7, 8, 13); quarter(state, 3, 4, 9, 14);
        }
        ByteBuffer out = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN);
        for (int i : new int[]{0, 1, 2, 3, 12, 13, 14, 15}) out.putInt(state[i]);
        Arrays.fill(state, 0); return out.array();
    }
    static void quarter(int[] x, int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], 7);
    }

    /** STORED entries with local-header padding; no reliance on platform zipalign. */
    static final class AlignedZip implements AutoCloseable {
        final CountingOutputStream count;
        final ZipOutputStream zip;
        final Set<String> entries = new HashSet<>();
        AlignedZip(Path path) throws IOException {
            count = new CountingOutputStream(new BufferedOutputStream(Files.newOutputStream(path)));
            zip = new ZipOutputStream(count, StandardCharsets.UTF_8);
        }
        void put(String name, byte[] bytes) throws IOException {
            if (!entries.add(name)) throw new IOException("Output entry collision");
            ZipEntry entry = new ZipEntry(name);
            entry.setTimeLocal(java.time.LocalDateTime.of(2000, 1, 1, 0, 0)); entry.setMethod(ZipEntry.STORED);
            entry.setSize(bytes.length); entry.setCompressedSize(bytes.length);
            CRC32 crc = new CRC32(); crc.update(bytes); entry.setCrc(crc.getValue());
            int alignment = name.endsWith(".so") ? 16384 : 4;
            long start = count.count + 30 + name.getBytes(StandardCharsets.UTF_8).length;
            int padding = (int) ((alignment - (start % alignment)) % alignment);
            if (padding != 0) {
                if (padding < 4) padding += alignment;
                byte[] extra = new byte[padding];
                extra[0] = (byte) 0xfe; extra[1] = (byte) 0xca;
                extra[2] = (byte) (padding - 4); extra[3] = (byte) ((padding - 4) >>> 8);
                entry.setExtra(extra);
            }
            zip.putNextEntry(entry); zip.write(bytes); zip.closeEntry();
        }
        public void close() throws IOException { zip.close(); }
    }
    static final class CountingOutputStream extends FilterOutputStream {
        long count;
        CountingOutputStream(OutputStream out) { super(out); }
        public void write(int b) throws IOException { out.write(b); count++; }
        public void write(byte[] bytes, int off, int len) throws IOException { out.write(bytes, off, len); count += len; }
    }
}
