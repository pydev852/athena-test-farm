// SplitRun: drives Athena's NetworkSplit (com.kin.athena.service.shizuku, the Wi-Fi-only watcher) on app_process as
// the shell uid (or root), the way the Shizuku user service would, for scripts/netexp.py ("split" experiment).
//   CLASSPATH=/data/local/tmp/nx/athena.apk:/data/local/tmp/nx/split.dex app_process /system/bin SplitRun <ctl> [pidfile]
// <ctl> is a file the harness polls every 20 ms for new lines:
//   update <uid,uid|->   NetworkSplit.update(uids)
//   stop                 NetworkSplit.stop() (removes its rules, unregisters), then keeps running until "exit"
//   exit                 System.exit(0) without stop()
// Output lines: "S <ms> <event> ...": RULE chain=<c> uid=<u> deny=0|1 ok=0|1 took=<ms> (every setRule),
// CHAIN chain=<c> on=0|1 ok=0|1, STATE <describe()> on every change, STOPPED took=<ms>.
// The two helpers are the binder calls the user service makes: setUidFirewallRule(chain, uid, DENY|DEFAULT) and
// setFirewallChainEnabled(chain, on); a release of a uid without a bit counts as done (as ChainSync does).
import android.content.ContextWrapper;
import android.os.IBinder;
import java.io.RandomAccessFile;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

public class SplitRun {
    static Object cm;

    static long now() { return System.currentTimeMillis(); }

    static synchronized void log(String s) { System.out.println("S " + now() + " " + s); System.out.flush(); }

    static Object cm() throws Exception {
        Object b = Class.forName("android.os.ServiceManager").getMethod("getService", String.class).invoke(null, "connectivity");
        return Class.forName("android.net.IConnectivityManager$Stub").getMethod("asInterface", IBinder.class).invoke(null, b);
    }

    static Object inv(String name, Object... a) throws Throwable {
        for (int attempt = 0; attempt < 2; attempt++) {
            for (Method m : cm.getClass().getMethods()) {
                if (!m.getName().equals(name) || m.getParameterTypes().length != a.length) continue;
                try {
                    return m.invoke(cm, a);
                } catch (InvocationTargetException e) {
                    Throwable c = e.getCause();
                    if (attempt == 0 && c instanceof android.os.DeadObjectException) { cm = cm(); break; }
                    throw c;
                }
            }
        }
        throw new NoSuchMethodException(name);
    }

    static boolean setRule(int chain, int uid, boolean deny) {
        long t0 = now();
        boolean ok;
        String why = "";
        try {
            inv("setUidFirewallRule", chain, uid, deny ? 2 : 0);
            ok = true;
        } catch (Throwable t) {
            why = String.valueOf(t).replace('\n', ' ');
            ok = !deny && (why.contains("does not have entry") || why.contains("No such file") || why.contains("(code 2)"));
        }
        log("RULE chain=" + chain + " uid=" + uid + " deny=" + (deny ? 1 : 0) + " ok=" + (ok ? 1 : 0) + " took=" + (now() - t0)
                + (why.isEmpty() ? "" : " why=" + why.substring(0, Math.min(120, why.length()))));
        return ok;
    }

    static boolean setChain(int chain, boolean on) {
        boolean ok;
        try {
            inv("setFirewallChainEnabled", chain, on);
            ok = true;
        } catch (Throwable t) {
            ok = false;
            log("CHAINERR " + t);
        }
        log("CHAIN chain=" + chain + " on=" + (on ? 1 : 0) + " ok=" + (ok ? 1 : 0));
        return ok;
    }

    public static void main(String[] a) throws Throwable {
        Thread.setDefaultUncaughtExceptionHandler((th, e) -> {
            java.io.StringWriter sw = new java.io.StringWriter();
            e.printStackTrace(new java.io.PrintWriter(sw));
            log("UNCAUGHT in " + th.getName() + ": " + sw.toString().replace('\n', '|'));
        });
        if (a.length > 1) {
            try (java.io.FileWriter w = new java.io.FileWriter(a[1])) { w.write(String.valueOf(android.os.Process.myPid())); }
        }
        cm = cm();
        ClassLoader cl = SplitRun.class.getClassLoader();
        Class<?> f3 = Class.forName("kotlin.jvm.functions.Function3", true, cl);
        Class<?> f2 = Class.forName("kotlin.jvm.functions.Function2", true, cl);
        Object rule = Proxy.newProxyInstance(cl, new Class<?>[]{f3}, handler(x -> setRule((Integer) x[0], (Integer) x[1], (Boolean) x[2])));
        Object chain = Proxy.newProxyInstance(cl, new Class<?>[]{f2}, handler(x -> setChain((Integer) x[0], (Boolean) x[1])));
        Class<?> ns = Class.forName("com.kin.athena.service.shizuku.NetworkSplit", true, cl);
        long t0 = now();
        Object split = ns.getConstructors()[0].newInstance(new ContextWrapper(null), rule, chain);
        Method update = ns.getMethod("update", int[].class), stop = ns.getMethod("stop"), describe = ns.getMethod("describe");
        log("STARTED uid=" + android.os.Process.myUid() + " took=" + (now() - t0));
        String state = "";
        long off = 0;
        while (true) {
            String s = String.valueOf(describe.invoke(split));
            if (!s.equals(state)) { state = s; log("STATE " + s); }
            try (RandomAccessFile r = new RandomAccessFile(a[0], "r")) {
                if (r.length() > off) {
                    r.seek(off);
                    String line;
                    while ((line = r.readLine()) != null) {
                        off = r.getFilePointer();
                        line = line.trim();
                        if (line.isEmpty()) continue;
                        log("CMD " + line);
                        if (line.startsWith("update")) {
                            String v = line.substring(6).trim();
                            int[] u = new int[0];
                            if (!v.isEmpty() && !v.equals("-")) {
                                String[] p = v.split(",");
                                u = new int[p.length];
                                for (int i = 0; i < p.length; i++) u[i] = Integer.parseInt(p[i]);
                            }
                            update.invoke(split, (Object) u);
                        } else if (line.equals("stop")) {
                            long t = now();
                            stop.invoke(split);
                            log("STOPPED took=" + (now() - t) + " state=" + describe.invoke(split));
                        } else if (line.equals("exit")) {
                            log("EXIT");
                            System.exit(0);
                        }
                    }
                }
            } catch (java.io.FileNotFoundException e) {
                // not written yet
            }
            Thread.sleep(20);
        }
    }

    interface Call { Object run(Object[] x); }

    static InvocationHandler handler(Call c) {
        return (proxy, m, args) -> {
            switch (m.getName()) {
                case "invoke": return c.run(args);
                case "hashCode": return System.identityHashCode(proxy);
                case "equals": return proxy == args[0];
                default: return "SplitRun proxy";
            }
        };
    }
}
