import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import org.jf.dexlib2.*;
import org.jf.dexlib2.dexbacked.*;
import org.jf.dexlib2.iface.*;
import org.jf.dexlib2.iface.instruction.*;
import org.jf.dexlib2.iface.instruction.formats.*;
import org.jf.dexlib2.iface.reference.*;
import org.jf.dexlib2.immutable.*;
import org.jf.dexlib2.immutable.instruction.*;
import org.jf.dexlib2.immutable.reference.*;
import org.jf.dexlib2.writer.pool.*;
import org.jf.dexlib2.writer.io.*;
public final class MigrateAssets {
 static List<ImmutableMethodParameter> parameters(Method method){
  List<ImmutableMethodParameter> result=new ArrayList<>();
  for(MethodParameter p:method.getParameters())result.add(new ImmutableMethodParameter(p.getType(),p.getAnnotations(),null));
  return result;
 }
 public static void main(String[] args)throws Exception{
  int changed=0;Path output=Path.of(args[1]);Files.createDirectories(output);
  Map<String,String> names=args.length>3?Map.of("open",args[3],"openFd",args[4],"list",args[5]):Collections.emptyMap();
  try(ZipFile zip=new ZipFile(args[0])){
   for(ZipEntry entry:Collections.list(zip.entries())){
    if(!entry.getName().matches("classes[0-9]*\\.dex"))continue;
    DexBackedDexFile dex=new DexBackedDexFile(null,zip.getInputStream(entry).readAllBytes());List<ClassDef> classes=new ArrayList<>();
    for(ClassDef cls:dex.getClasses()){
     List<Method> methods=new ArrayList<>();
     for(Method method:cls.getMethods()){
      MethodImplementation impl=method.getImplementation();if(impl==null){methods.add(new ImmutableMethod(method.getDefiningClass(),method.getName(),parameters(method),method.getReturnType(),method.getAccessFlags(),method.getAnnotations(),method.getHiddenApiRestrictions(),null));continue;}
      List<Instruction> instructions=new ArrayList<>();
      for(Instruction ins:impl.getInstructions()){
       Instruction replacement=ins;
       if(ins instanceof ReferenceInstruction&&((ReferenceInstruction)ins).getReference() instanceof MethodReference){
        MethodReference ref=(MethodReference)((ReferenceInstruction)ins).getReference();
        if(ref.getDefiningClass().equals("Landroid/content/res/AssetManager;")&&names.containsKey(ref.getName())){
         List<String> params=new ArrayList<>();params.add("Landroid/content/res/AssetManager;");for(CharSequence param:ref.getParameterTypes())params.add(param.toString());
         MethodReference target=new ImmutableMethodReference(args[2],names.get(ref.getName()),params,ref.getReturnType());
         if(ins.getOpcode()==Opcode.INVOKE_VIRTUAL){Instruction35c i=(Instruction35c)ins;replacement=new ImmutableInstruction35c(Opcode.INVOKE_STATIC,i.getRegisterCount(),i.getRegisterC(),i.getRegisterD(),i.getRegisterE(),i.getRegisterF(),i.getRegisterG(),target);changed++;}
         else if(ins.getOpcode()==Opcode.INVOKE_VIRTUAL_RANGE){Instruction3rc i=(Instruction3rc)ins;replacement=new ImmutableInstruction3rc(Opcode.INVOKE_STATIC_RANGE,i.getStartRegister(),i.getRegisterCount(),target);changed++;}
        }
       }
       instructions.add(replacement);
      }
      methods.add(new ImmutableMethod(method.getDefiningClass(),method.getName(),parameters(method),method.getReturnType(),method.getAccessFlags(),method.getAnnotations(),method.getHiddenApiRestrictions(),new ImmutableMethodImplementation(impl.getRegisterCount(),instructions,impl.getTryBlocks(),Collections.emptyList())));
     }
     classes.add(new ImmutableClassDef(cls.getType(),cls.getAccessFlags(),cls.getSuperclass(),cls.getInterfaces(),null,cls.getAnnotations(),cls.getFields(),methods));
    }
    MemoryDataStore store=new MemoryDataStore();DexPool.writeTo(store,new ImmutableDexFile(dex.getOpcodes(),classes));Files.write(output.resolve(entry.getName()),store.getData());store.close();
   }
  }
  System.out.println("Migrated asset calls="+changed);
 }
}
