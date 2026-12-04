// Chain9: the OEM_DENY_3 firewall chain (ConnectivityManager chain 9) through IConnectivityManager binder calls, the way
// Shizuku-based firewalls write it, for shizuku.py (a "foreign" deny by another app in the sharedchain scenario, and reads
// on images whose Connectivity module has no `cmd connectivity set-chain3-enabled`). Run as the shell uid (or root):
//   CLASSPATH=/data/local/tmp/sz/chain9.dex app_process /system/bin Chain9 <command> [args]
// Commands: methods | chain | enable 0|1 | deny <uid>... | default <uid>... | allow <uid>... | get <uid>...
// Rules: 0 = DEFAULT, 1 = ALLOW, 2 = DENY. Methods are looked up by name and parameter count (no transaction numbers).
// getUidFirewallRule / getFirewallChainEnabled exist from the Android 14 module on; on 13 they print "n/a".
import java.lang.reflect.Method;

public class Chain9 {
    static final int CHAIN = 9;
    static Object cm;

    static Method find(String name, int n) {
        for (Method m : cm.getClass().getMethods()) if (m.getName().equals(name) && m.getParameterTypes().length == n) return m;
        return null;
    }

    static Object call(String name, Object... a) throws Throwable {
        Method m = find(name, a.length);
        if (m == null) return "n/a";
        try {
            return m.invoke(cm, a);
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw e.getCause();
        }
    }

    public static void main(String[] args) throws Throwable {
        Class<?> sm = Class.forName("android.os.ServiceManager");
        Object b = sm.getMethod("getService", String.class).invoke(null, "connectivity");
        cm = Class.forName("android.net.IConnectivityManager$Stub").getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, b);
        String c = args.length > 0 ? args[0] : "methods";
        if (c.equals("methods")) {
            StringBuilder s = new StringBuilder();
            for (Method m : cm.getClass().getMethods()) {
                String n = m.getName();
                if (n.contains("Firewall") || n.contains("firewall")) s.append(n).append("/").append(m.getParameterTypes().length).append(" ");
            }
            System.out.println("methods " + s.toString().trim());
            return;
        }
        if (c.equals("chain")) {
            try {
                System.out.println("chain " + call("getFirewallChainEnabled", CHAIN));
            } catch (Throwable t) {
                System.out.println("chain error " + t);
            }
            return;
        }
        if (c.equals("enable")) {
            boolean on = args.length > 1 && args[1].equals("1");
            try {
                System.out.println("enable " + on + " -> " + call("setFirewallChainEnabled", CHAIN, on));
            } catch (Throwable t) {
                System.out.println("enable error " + t);
            }
            return;
        }
        for (int i = 1; i < args.length; i++) {
            int uid = Integer.parseInt(args[i]);
            try {
                if (c.equals("get")) System.out.println(uid + " " + call("getUidFirewallRule", CHAIN, uid));
                else {
                    int rule = c.equals("deny") ? 2 : c.equals("allow") ? 1 : 0;
                    System.out.println(uid + " " + c + " -> " + call("setUidFirewallRule", CHAIN, uid, rule));
                }
            } catch (Throwable t) {
                System.out.println(uid + " " + c + " error " + t);
            }
        }
    }
}
