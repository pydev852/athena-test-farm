// AudioMode: holds an audio mode like a VoIP app in a call (Discord, WhatsApp: AudioManager.setMode(MODE_IN_COMMUNICATION)),
// for enginerepro.py's P_call scenario. Run on the emulator with app_process (no app, no Context; reflection only, so
// it compiles with a plain javac and works across API levels):
//   CLASSPATH=/data/local/tmp/er/audiomode.dex app_process /system/bin AudioMode <mode> <secs> [package]
// mode 3 = MODE_IN_COMMUNICATION, 2 = MODE_IN_CALL, 0 = MODE_NORMAL. Calls IAudioService.setMode(mode, binder, package),
// prints getMode() before, after and at the end, holds the mode for <secs> (the binder keeps the mode owner alive),
// then sets MODE_NORMAL again. Each failure is printed, never fatal.
import java.lang.reflect.Method;

public class AudioMode {
    static Object svc;

    static Object call(String name, Object... want) throws Exception {
        for (Method m : svc.getClass().getMethods()) {
            if (!m.getName().equals(name)) continue;
            Class<?>[] p = m.getParameterTypes();
            Object[] a = new Object[p.length];
            int ints = 0;
            for (int i = 0; i < p.length; i++) {
                if (p[i] == int.class) a[i] = ints++ == 0 && want.length > 0 ? want[0] : 0;
                else if (p[i] == boolean.class) a[i] = false;
                else if (p[i] == long.class) a[i] = 0L;
                else if (p[i] == String.class) a[i] = want.length > 2 ? want[2] : "com.android.shell";
                else if (p[i].getName().equals("android.os.IBinder")) a[i] = want.length > 1 ? want[1] : null;
                else a[i] = null;
            }
            return m.invoke(svc, a);
        }
        throw new NoSuchMethodException(name);
    }

    public static void main(String[] args) throws Exception {
        int mode = Integer.parseInt(args[0]);
        double secs = Double.parseDouble(args[1]);
        String pkg = args.length > 2 ? args[2] : "com.android.shell";
        Class<?> sm = Class.forName("android.os.ServiceManager");
        Object b = sm.getMethod("getService", String.class).invoke(null, "audio");
        Class<?> stub = Class.forName("android.media.IAudioService$Stub");
        svc = stub.getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, b);
        Object cb = Class.forName("android.os.Binder").getConstructor().newInstance();
        try { System.out.println("mode before " + call("getMode")); } catch (Throwable t) { System.out.println("getMode: " + t); }
        try {
            call("setMode", mode, cb, pkg);
            System.out.println("setMode(" + mode + ") ok");
        } catch (Throwable t) {
            Throwable c = t.getCause() != null ? t.getCause() : t;
            System.out.println("setMode(" + mode + ") failed: " + c);
        }
        try { System.out.println("mode after " + call("getMode")); } catch (Throwable t) { System.out.println("getMode: " + t); }
        System.out.flush();
        Thread.sleep((long) (secs * 1000));
        try { System.out.println("mode at end " + call("getMode")); } catch (Throwable t) { System.out.println("getMode: " + t); }
        try {
            call("setMode", 0, cb, pkg);
            System.out.println("setMode(0) ok");
        } catch (Throwable t) {
            System.out.println("setMode(0) failed: " + (t.getCause() != null ? t.getCause() : t));
        }
        try { System.out.println("mode final " + call("getMode")); } catch (Throwable t) { System.out.println("getMode: " + t); }
    }
}
