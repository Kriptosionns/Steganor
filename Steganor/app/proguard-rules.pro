# JNI entry points are looked up by name from native code.
-keep class com.steganor.app.engine.NativeEngine { *; }
-keepclasseswithmembernames class * { native <methods>; }
