import java.io.*;
import java.util.*;
import org.jf.dexlib2.*;
import org.jf.dexlib2.dexbacked.*;
import org.jf.dexlib2.iface.*;
import org.jf.dexlib2.iface.instruction.*;
import org.jf.dexlib2.iface.instruction.formats.*;
import org.jf.dexlib2.iface.reference.*;
import org.jf.dexlib2.iface.value.*;
import org.jf.dexlib2.immutable.*;
import org.jf.dexlib2.immutable.instruction.*;
import org.jf.dexlib2.immutable.reference.*;
import org.jf.dexlib2.immutable.value.*;
import org.jf.dexlib2.rewriter.*;
import org.jf.dexlib2.writer.io.*;
import org.jf.dexlib2.writer.pool.*;

/** Only the injected template is rewritten; input DEX files never enter this writer. */
final class RuntimeDex {
    static byte[] rewrite(byte[] bytes, AssetCrypt.Input input, String boot, String bridge,
            String bootLibrary, String pineLibrary, Map<String, String> nativeNames) throws IOException {
        DexBackedDexFile source = new DexBackedDexFile(null, bytes);
        String bootType = "L" + AssetCrypt.BOOT + ";", bridgeType = "L" + AssetCrypt.BRIDGE + ";";
        String application = "L" + input.manifest.application().replace('.', '/') + ";";
        Map<String, String> types = new HashMap<>(), methods = new HashMap<>();
        Set<String> occupied = new HashSet<>(input.classes.keySet());
        for (ClassDef cls : source.getClasses()) {
            String original = cls.getType(), replacement;
            if (original.equals(bootType) || original.startsWith(bootType.substring(0, bootType.length() - 1) + "$"))
                replacement = "L" + boot + original.substring(bootType.length() - 1);
            else if (original.equals(bridgeType) || original.startsWith(bridgeType.substring(0, bridgeType.length() - 1) + "$"))
                replacement = "L" + bridge + original.substring(bridgeType.length() - 1);
            else if (original.startsWith("Lassetcrypt/template/"))
                replacement = "L" + AssetCrypt.randomClass(original.substring(1, original.length() - 1)) + ";";
            else replacement = original;
            if (!occupied.add(replacement)) throw new IOException("Runtime class collision");
            if (!original.equals(replacement)) types.put(original, replacement);
            if (original.startsWith("Lassetcrypt/template/")) {
                Set<String> usedNames = new HashSet<>();
                for (Method method : cls.getMethods()) usedNames.add(method.getName());
                for (Method method : cls.getMethods()) {
                    String name = method.getName(), renamed = nativeNames.get(name);
                    if (renamed == null && (method.getAccessFlags() & (AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue())) != 0 && !name.startsWith("<")) {
                        do { renamed = AssetCrypt.token(name.length()); } while (!usedNames.add(renamed));
                    }
                    if (renamed != null) methods.put(methodKey(method), renamed);
                }
            }
        }
        if (!types.containsKey(bootType) || !types.containsKey(bridgeType)) throw new IOException("Runtime template classes are missing");
        Map<String, String> strings = Map.of("CALLERS_PLACEHOLDER", String.join("\n", input.callers),
            "assetcrypt_boot", bootLibrary, "assetcrypt_pine", pineLibrary);
        // Replace Boot's real superclass invocations before globally rewriting references.
        List<ClassDef> prepared = new ArrayList<>();
        for (ClassDef cls : source.getClasses()) {
            if (!cls.getType().equals(bootType)) { prepared.add(cls); continue; }
            List<Method> bootMethods = new ArrayList<>();
            for (Method method : cls.getMethods()) {
                MethodImplementation impl = method.getImplementation();
                if (impl == null) { bootMethods.add(method); continue; }
                List<Instruction> instructions = new ArrayList<>();
                for (Instruction ins : impl.getInstructions()) {
                    Instruction replacement = ins;
                    if (ins instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference ref
                            && ref.getDefiningClass().equals("Landroid/app/Application;")
                            && ((ref.getName().equals("<init>") && method.getName().equals("<init>"))
                                || ins.getOpcode() == Opcode.INVOKE_SUPER || ins.getOpcode() == Opcode.INVOKE_SUPER_RANGE)) {
                        MethodReference target = new ImmutableMethodReference(application, ref.getName(), ref.getParameterTypes(), ref.getReturnType());
                        if (ins instanceof Instruction35c i)
                            replacement = new ImmutableInstruction35c(ins.getOpcode(), i.getRegisterCount(), i.getRegisterC(), i.getRegisterD(), i.getRegisterE(), i.getRegisterF(), i.getRegisterG(), target);
                        else if (ins instanceof Instruction3rc i)
                            replacement = new ImmutableInstruction3rc(ins.getOpcode(), i.getStartRegister(), i.getRegisterCount(), target);
                    }
                    instructions.add(replacement);
                }
                bootMethods.add(copyMethod(method, method.getName(), new ImmutableMethodImplementation(impl.getRegisterCount(), instructions, impl.getTryBlocks(), impl.getDebugItems())));
            }
            prepared.add(new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), application, cls.getInterfaces(), null, cls.getAnnotations(), cls.getFields(), bootMethods));
        }
        DexRewriter rewriter = new DexRewriter(new RewriterModule() {
            @Override public Rewriter<String> getTypeRewriter(Rewriters r) {
                return new TypeRewriter() {
                    @Override protected String rewriteUnwrappedType(String value) { return types.getOrDefault(value, value); }
                };
            }
            @Override public Rewriter<MethodReference> getMethodReferenceRewriter(Rewriters r) {
                return reference -> {
                    MethodReference base = new MethodReferenceRewriter(r).rewrite(reference);
                    String name = methods.getOrDefault(methodKey(reference), reference.getName());
                    return new ImmutableMethodReference(base.getDefiningClass(), name, base.getParameterTypes(), base.getReturnType());
                };
            }
            @Override public Rewriter<Method> getMethodRewriter(Rewriters r) {
                return method -> {
                    Method base = new MethodRewriter(r).rewrite(method);
                    return copyMethod(base, methods.getOrDefault(methodKey(method), method.getName()), base.getImplementation());
                };
            }
            @Override public Rewriter<EncodedValue> getEncodedValueRewriter(Rewriters r) {
                return value -> value instanceof StringEncodedValue s && strings.containsKey(s.getValue())
                    ? new ImmutableStringEncodedValue(strings.get(s.getValue())) : new EncodedValueRewriter(r).rewrite(value);
            }
            @Override public Rewriter<Instruction> getInstructionRewriter(Rewriters r) {
                return instruction -> {
                    if (instruction instanceof ReferenceInstruction ref && ref.getReference() instanceof StringReference string && strings.containsKey(string.getString())) {
                        ImmutableStringReference replacement = new ImmutableStringReference(strings.get(string.getString()));
                        if (instruction instanceof Instruction21c i) return new ImmutableInstruction21c(instruction.getOpcode(), i.getRegisterA(), replacement);
                        if (instruction instanceof Instruction31c i) return new ImmutableInstruction31c(instruction.getOpcode(), i.getRegisterA(), replacement);
                    }
                    return new InstructionRewriter(r).rewrite(instruction);
                };
            }
        });
        MemoryDataStore store = new MemoryDataStore();
        try {
            DexPool.writeTo(store, rewriter.getDexFileRewriter().rewrite(new ImmutableDexFile(source.getOpcodes(), prepared)));
            return store.getData();
        } finally { store.close(); }
    }
    static String methodKey(MethodReference method) {
        StringBuilder key = new StringBuilder(method.getDefiningClass()).append('#').append(method.getName()).append('(');
        for (CharSequence parameter : method.getParameterTypes()) key.append(parameter);
        return key.append(')').append(method.getReturnType()).toString();
    }
    static ImmutableMethod copyMethod(Method method, String name, MethodImplementation implementation) {
        return new ImmutableMethod(method.getDefiningClass(), name, method.getParameters(), method.getReturnType(), method.getAccessFlags(), method.getAnnotations(), method.getHiddenApiRestrictions(), implementation);
    }
}
