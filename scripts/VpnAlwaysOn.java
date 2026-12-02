// VpnAlwaysOn: sets or clears the Always-on VPN app like Settings > VPN > Always-on VPN, for enginerepro.py's P_call
// scenario (so Android's "Disconnected from always-on VPN" notification can appear). Run as root with app_process:
//   CLASSPATH=/data/local/tmp/er/audiomode.dex app_process /system/bin VpnAlwaysOn <package|-> [lockdown 0|1]
// API 31+: IVpnManager ("vpn_management"); API 30: IConnectivityManager ("connectivity"). setAlwaysOnVpnPackage(user 0,
// package or null, lockdown, null allowlist), then prints getAlwaysOnVpnPackage(0). Reflection only.
import java.lang.reflect.Method;

public class VpnAlwaysOn {
    public static void main(String[] args) throws Exception {
        String pkg = args[0].equals("-") ? null : args[0];
        boolean lockdown = args.length > 1 && args[1].equals("1");
        Class<?> sm = Class.forName("android.os.ServiceManager");
        Object svc = null;
        for (String[] s : new String[][]{{"vpn_management", "android.net.IVpnManager$Stub"},
                                          {"connectivity", "android.net.IConnectivityManager$Stub"}}) {
            try {
                Object b = sm.getMethod("getService", String.class).invoke(null, s[0]);
                if (b == null) continue;
                Object o = Class.forName(s[1]).getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, b);
                for (Method m : o.getClass().getMethods()) if (m.getName().equals("setAlwaysOnVpnPackage")) svc = o;
                if (svc != null) { System.out.println("service " + s[0]); break; }
            } catch (Throwable t) {
                System.out.println(s[0] + ": " + t);
            }
        }
        if (svc == null) { System.out.println("no setAlwaysOnVpnPackage"); return; }
        for (Method m : svc.getClass().getMethods()) {
            if (!m.getName().equals("setAlwaysOnVpnPackage")) continue;
            Class<?>[] p = m.getParameterTypes();
            Object[] a = new Object[p.length];
            for (int i = 0; i < p.length; i++) {
                if (p[i] == int.class) a[i] = 0;
                else if (p[i] == boolean.class) a[i] = lockdown;
                else if (p[i] == String.class) a[i] = pkg;
                else a[i] = null;
            }
            try {
                System.out.println("setAlwaysOnVpnPackage(" + pkg + ", lockdown=" + lockdown + ") -> " + m.invoke(svc, a));
            } catch (Throwable t) {
                System.out.println("setAlwaysOnVpnPackage failed: " + (t.getCause() != null ? t.getCause() : t));
            }
        }
        for (Method m : svc.getClass().getMethods()) {
            if (m.getName().equals("getAlwaysOnVpnPackage") && m.getParameterTypes().length == 1) {
                try { System.out.println("always-on now: " + m.invoke(svc, 0)); } catch (Throwable t) { System.out.println("get: " + t); }
            }
        }
    }
}
