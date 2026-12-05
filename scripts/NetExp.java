// NetExp: binder calls and network callbacks as the shell uid (what a Shizuku user service can do), for scripts/netexp.py.
//   CLASSPATH=/data/local/tmp/nx/netexp.dex app_process /system/bin NetExp <command> [args]
// Commands:
//   now                                      System.currentTimeMillis()
//   methods <service> <StubClass> [regex]    binder methods (name/param types) of a system service interface
//   call <service> <StubClass> <method> <arg>...   one binder call; args i:N z:true|false s:text l:N ia:1,2 n (null)
//                                            prints "CALL <method> t0=<ms> t1=<ms> -> <result>" or "-> EXC <exception>"
//   nets                                     every network: "NET id=<netId> tr=wifi|cell|.. iface=<if> valid=0|1
//                                            notmetered=0|1 default=0|1"
//   watch <cb|poll> <secs> w=<uid,..> c=<uid,..> [norule]
//                                            Athena-style watcher: on every default-network change put the w= uids on
//                                            the OEM_DENY_3 chain (9) while the default network is Wi-Fi and the c= uids
//                                            while it is cellular (binder setUidFirewallRule, chain enabled at start).
//                                            cb = ConnectivityManager.registerDefaultNetworkCallback from the shell
//                                            (FakeContext, package com.android.shell) plus a listen on every Wi-Fi network
//                                            (WIFIAVAIL/WIFIVALID/WIFILOST); early = cb, but the w= uids are denied while
//                                            any Wi-Fi network is connected (before validation / default switch);
//                                            poll = getActiveNetwork every 25 ms.
//                                            Lines: "W <ms> <event> ..."; at the end the rules are reset, chain disabled.
import android.content.Context;
import android.content.ContextWrapper;
import android.content.pm.ApplicationInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class NetExp {
    static final String SHELL = "com.android.shell";

    static long now() { return System.currentTimeMillis(); }

    static Object svc(String name, String stub) throws Exception {
        Class<?> sm = Class.forName("android.os.ServiceManager");
        Object b = sm.getMethod("getService", String.class).invoke(null, name);
        if (b == null) throw new RuntimeException("no service " + name);
        return Class.forName(stub).getMethod("asInterface", IBinder.class).invoke(null, b);
    }

    static Object cm() throws Exception { return svc("connectivity", "android.net.IConnectivityManager$Stub"); }

    static Object arg(String a, Class<?> t) {
        if (a.equals("n")) return null;
        if (a.equals("o:oemprefs")) {  // an empty android.net.OemNetworkPreferences (S+)
            try {
                Class<?> b = Class.forName("android.net.OemNetworkPreferences$Builder");
                Object bb = b.getConstructor().newInstance();
                return b.getMethod("build").invoke(bb);
            } catch (Throwable e) { throw new RuntimeException(e); }
        }
        String v = a.substring(a.indexOf(':') + 1);
        if (a.startsWith("i:")) return Integer.parseInt(v);
        if (a.startsWith("l:")) return Long.parseLong(v);
        if (a.startsWith("z:")) return Boolean.parseBoolean(v);
        if (a.startsWith("ia:")) {
            if (v.isEmpty()) return new int[0];
            String[] p = v.split(",");
            int[] r = new int[p.length];
            for (int i = 0; i < p.length; i++) r[i] = Integer.parseInt(p[i]);
            return r;
        }
        return v;
    }

    static boolean fits(Class<?> t, String a) {
        if (a.equals("n") || a.startsWith("o:")) return !t.isPrimitive();
        if (a.startsWith("i:")) return t == int.class || t == Integer.class;
        if (a.startsWith("l:")) return t == long.class || t == Long.class;
        if (a.startsWith("z:")) return t == boolean.class || t == Boolean.class;
        if (a.startsWith("ia:")) return t == int[].class;
        return t == String.class || t == CharSequence.class;
    }

    static Method find(Object o, String name, String[] args) {
        Method any = null;
        for (Method m : o.getClass().getMethods()) {
            if (!m.getName().equals(name) || m.getParameterTypes().length != args.length) continue;
            any = m;
            boolean ok = true;
            for (int i = 0; i < args.length; i++) ok &= fits(m.getParameterTypes()[i], args[i]);
            if (ok) return m;
        }
        return any;
    }

    static String show(Object r) {
        if (r == null) return "null";
        if (r instanceof int[]) return Arrays.toString((int[]) r);
        if (r instanceof Object[]) return Arrays.toString((Object[]) r);
        return String.valueOf(r).replace('\n', ' ');
    }

    /** method by name with the first matching arity; Network/String/other params are filled from `fill` */
    static Object inv(Object o, String name, Object... a) throws Throwable {
        for (Method m : o.getClass().getMethods()) {
            if (!m.getName().equals(name) || m.getParameterTypes().length != a.length) continue;
            try {
                return m.invoke(o, a);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            } catch (IllegalArgumentException e) {
                continue;
            }
        }
        throw new NoSuchMethodException(name + "/" + a.length);
    }

    /** getNetworkCapabilities(Network[, callingPackage[, attributionTag]]) whatever this release's signature is */
    static NetworkCapabilities caps(Object c, Network n) throws Throwable {
        for (Method m : c.getClass().getMethods()) {
            if (!m.getName().equals("getNetworkCapabilities")) continue;
            Class<?>[] p = m.getParameterTypes();
            if (p.length == 0 || p[0] != Network.class) continue;
            Object[] a = new Object[p.length];
            a[0] = n;
            boolean firstStr = true;
            for (int i = 1; i < p.length; i++) {
                if (p[i] == String.class) { a[i] = firstStr ? SHELL : null; firstStr = false; }
                else if (p[i] == int.class) a[i] = 0;
                else if (p[i] == boolean.class) a[i] = false;
            }
            try {
                return (NetworkCapabilities) m.invoke(c, a);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        }
        return null;
    }

    static String tr(NetworkCapabilities nc) {
        if (nc == null) return "none";
        List<String> s = new ArrayList<>();
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) s.add("wifi");
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) s.add("cell");
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) s.add("eth");
        if (nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) s.add("vpn");
        return s.isEmpty() ? "other" : String.join("+", s);
    }

    static void nets() throws Throwable {
        Object c = cm();
        Network act = null;
        try { act = (Network) inv(c, "getActiveNetwork"); } catch (Throwable t) { System.out.println("getActiveNetwork " + t); }
        Network[] ns = (Network[]) inv(c, "getAllNetworks");
        System.out.println("ACTIVE " + act);
        for (Network n : ns) {
            NetworkCapabilities nc = null;
            String iface = "?";
            try { nc = caps(c, n); } catch (Throwable t) { System.out.println("caps " + n + " " + t); }
            try { LinkProperties lp = (LinkProperties) inv(c, "getLinkProperties", n); iface = lp == null ? "-" : lp.getInterfaceName(); }
            catch (Throwable t) { iface = "err"; }
            System.out.println("NET id=" + n + " tr=" + tr(nc) + " iface=" + iface
                    + " valid=" + (nc != null && nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ? 1 : 0)
                    + " notmetered=" + (nc != null && nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) ? 1 : 0)
                    + " default=" + (n.equals(act) ? 1 : 0)
                    + " caps=" + show(nc).replace(' ', '_'));
        }
    }

    // ---- watcher ----
    static Object W;  // IConnectivityManager
    static int[] wUids = new int[0], cUids = new int[0];
    static boolean rules = true;
    static String applied = "";

    static void log(String s) { System.out.println("W " + now() + " " + s); System.out.flush(); }

    static void rule(int uid, int r) {
        try {
            inv(W, "setUidFirewallRule", 9, uid, r);
        } catch (Throwable t) {
            String m = String.valueOf(t);
            if (!(r == 0 && m.contains("does not have entry"))) log("ruleerr uid=" + uid + " r=" + r + " " + m);
        }
    }

    static boolean early = false;          // "early": Wi-Fi-blocked uids denied as soon as any Wi-Fi network connects
    static java.util.Set<String> wifiNets = new java.util.HashSet<>();
    static int wState = -1, cState = -1;    // -1 unknown, 0 allowed, 1 denied

    static synchronized void apply(String t, String why) {
        if (!why.startsWith("wifi") && !t.equals(applied)) {
            if (!t.equals("wifi") && !t.equals("cell")) { log("KEEP tr=" + t + " (rules unchanged)"); return; }
            applied = t;
        }
        if (applied.isEmpty()) return;
        int w = (early ? !wifiNets.isEmpty() : applied.equals("wifi")) ? 1 : 0;
        int c = applied.equals("cell") ? 1 : 0;
        if (w == wState && c == cState) return;
        long t0 = now();
        if (rules) {
            if (w != wState) for (int u : wUids) rule(u, w == 1 ? 2 : 0);
            if (c != cState) for (int u : cUids) rule(u, c == 1 ? 2 : 0);
        }
        log("APPLY tr=" + applied + " w=" + w + " c=" + c + " why=" + why + " took=" + (now() - t0) + (rules ? "" : " (norule)"));
        wState = w; cState = c;
    }

    static int[] uids(String s) {
        String v = s.substring(2);
        if (v.isEmpty() || v.equals("-")) return new int[0];
        String[] p = v.split(",");
        int[] r = new int[p.length];
        for (int i = 0; i < p.length; i++) r[i] = Integer.parseInt(p[i]);
        return r;
    }

    static class FakeContext extends ContextWrapper {
        FakeContext() { super(null); }
        @Override public String getPackageName() { return SHELL; }
        @Override public String getOpPackageName() { return SHELL; }
        @Override public String getAttributionTag() { return null; }
        @Override public Context getApplicationContext() { return this; }
        @Override public Object getSystemService(String name) { return null; }  // R's ConnectivityManager() asks for one
        @Override public ApplicationInfo getApplicationInfo() {
            ApplicationInfo a = new ApplicationInfo();
            a.packageName = SHELL; a.uid = 2000; a.targetSdkVersion = Build.VERSION.SDK_INT;
            return a;
        }
    }

    static void watch(String[] a) throws Throwable {
        String mode = a[1];
        int secs = Integer.parseInt(a[2]);
        for (int i = 3; i < a.length; i++) {
            if (a[i].startsWith("w=")) wUids = uids(a[i]);
            else if (a[i].startsWith("c=")) cUids = uids(a[i]);
            else if (a[i].equals("norule")) rules = false;
        }
        if (mode.equals("early")) { early = true; mode = "cb"; }
        // app_process's default handler SIGKILLs the process on an uncaught exception (output lost): log it instead
        Thread.setDefaultUncaughtExceptionHandler((th, e) -> {
            java.io.StringWriter sw = new java.io.StringWriter();
            e.printStackTrace(new java.io.PrintWriter(sw));
            log("UNCAUGHT in " + th.getName() + ": " + sw.toString().replace('\n', '|'));
        });
        W = cm();
        if (rules) {
            try { inv(W, "setFirewallChainEnabled", 9, true); log("chain9 enabled"); }
            catch (Throwable t) { log("chainerr " + t); }
        }
        long end = now() + secs * 1000L;
        if (mode.equals("cb")) {
            Constructor<?> k = null;
            for (Constructor<?> x : ConnectivityManager.class.getDeclaredConstructors())
                if (x.getParameterTypes().length == 2 && x.getParameterTypes()[0] == Context.class) k = x;
            k.setAccessible(true);
            ConnectivityManager cmgr = (ConnectivityManager) k.newInstance(new FakeContext(), W);
            HandlerThread ht = new HandlerThread("nx");
            ht.start();
            ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network n) { log("AVAIL net=" + n); }
                @Override public void onBlockedStatusChanged(Network n, boolean b) { log("BLOCKED net=" + n + " " + b); }
                @Override public void onLost(Network n) { log("LOST net=" + n); }
                @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities nc) {
                    String t = tr(nc);
                    if (!t.equals(applied)) log("CAPS net=" + n + " tr=" + t);
                    apply(t, "cb");
                }
            };
            // every Wi-Fi network (not only the default): connect / validation / loss times
            ConnectivityManager.NetworkCallback wcb = new ConnectivityManager.NetworkCallback() {
                java.util.Set<String> valid = new java.util.HashSet<>();
                @Override public void onAvailable(Network n) {
                    log("WIFIAVAIL net=" + n);
                    wifiNets.add(n.toString());
                    apply(applied, "wifiavail");
                }
                @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities nc) {
                    if (nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) && valid.add(n.toString())) log("WIFIVALID net=" + n);
                }
                @Override public void onLost(Network n) {
                    log("WIFILOST net=" + n);
                    wifiNets.remove(n.toString()); valid.remove(n.toString());
                    apply(applied, "wifilost");
                }
            };
            try {
                Handler hd = new Handler(ht.getLooper());
                cmgr.registerNetworkCallback(new android.net.NetworkRequest.Builder()
                        .addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(), wcb, hd);
                cmgr.registerDefaultNetworkCallback(cb, hd);
                log("REGISTERED cb" + (early ? " early" : ""));
            } catch (Throwable t) {
                log("REGFAIL " + t);
                mode = "poll";
            }
            if (mode.equals("cb")) {
                while (now() < end) Thread.sleep(200);
                try { cmgr.unregisterNetworkCallback(cb); cmgr.unregisterNetworkCallback(wcb); } catch (Throwable t) { log("unreg " + t); }
            }
        }
        if (mode.equals("poll")) {
            log("POLL start");
            while (now() < end) {
                String t;
                try {
                    Network n = (Network) inv(W, "getActiveNetwork");
                    t = n == null ? "none" : tr(caps(W, n));
                } catch (Throwable e) { t = "err"; }
                if (!t.equals(applied)) log("POLLCHG tr=" + t);
                apply(t, "poll");
                Thread.sleep(25);
            }
        }
        if (rules) {
            for (int u : wUids) rule(u, 0);
            for (int u : cUids) rule(u, 0);
            try { inv(W, "setFirewallChainEnabled", 9, false); } catch (Throwable t) { log("chainerr " + t); }
        }
        log("END");
        System.exit(0);
    }

    public static void main(String[] a) throws Throwable {
        String c = a.length > 0 ? a[0] : "now";
        if (c.equals("now")) { System.out.println(now()); return; }
        if (c.equals("nets")) { nets(); return; }
        if (c.equals("getrules")) {  // getrules <chain,chain> <uid>...: "R <chain> <uid> <rule>" (getUidFirewallRule, 14+)
            Object o = cm();
            for (String ch : a[1].split(","))
                for (int i = 2; i < a.length; i++) {
                    String r;
                    try { r = show(inv(o, "getUidFirewallRule", Integer.parseInt(ch), Integer.parseInt(a[i]))); }
                    catch (Throwable t) { r = "EXC " + t.getClass().getSimpleName() + ":" + String.valueOf(t.getMessage()).replace(' ', '_'); }
                    System.out.println("R " + ch + " " + a[i] + " " + r);
                }
            return;
        }
        if (c.equals("watch")) { watch(a); return; }
        if (c.equals("requirevpn")) {  // requirevpn true|false <uid>: setRequireVpnForUids(add, UidRange[]{uid..uid})
            boolean add = Boolean.parseBoolean(a[1]);
            int uid = Integer.parseInt(a[2]);
            Class<?> ur = Class.forName("android.net.UidRange");
            Object r = ur.getConstructor(int.class, int.class).newInstance(uid, uid);
            Object arr = java.lang.reflect.Array.newInstance(ur, 1);
            java.lang.reflect.Array.set(arr, 0, r);
            Object o = cm();
            long t0 = now();
            try {
                Method m = null;
                for (Method x : o.getClass().getMethods()) if (x.getName().equals("setRequireVpnForUids")) m = x;
                if (m == null) { System.out.println("CALL setRequireVpnForUids NOMETHOD"); return; }
                m.invoke(o, add, arr);
                System.out.println("CALL setRequireVpnForUids t0=" + t0 + " t1=" + now() + " -> ok");
            } catch (InvocationTargetException e) {
                System.out.println("CALL setRequireVpnForUids t0=" + t0 + " t1=" + now() + " -> EXC " + String.valueOf(e.getCause()).replace('\n', ' '));
            }
            return;
        }
        if (c.equals("methods")) {
            Object o = svc(a[1], a[2]);
            String re = a.length > 3 ? a[3] : ".*";
            StringBuilder s = new StringBuilder();
            for (Method m : o.getClass().getMethods()) {
                if (!m.getName().matches(re)) continue;
                s.append(m.getName()).append("(");
                for (Class<?> p : m.getParameterTypes()) s.append(p.getSimpleName()).append(",");
                s.append(") ");
            }
            System.out.println("METHODS " + s.toString().trim());
            return;
        }
        if (c.equals("call")) {
            String[] args = Arrays.copyOfRange(a, 4, a.length);
            Object o;
            try { o = svc(a[1], a[2]); } catch (Throwable t) { System.out.println("CALL " + a[3] + " NOSERVICE " + t); return; }
            Method m = find(o, a[3], args);
            if (m == null) { System.out.println("CALL " + a[3] + " NOMETHOD"); return; }
            Object[] v = new Object[args.length];
            for (int i = 0; i < args.length; i++) v[i] = arg(args[i], m.getParameterTypes()[i]);
            long t0 = now();
            try {
                Object r = m.invoke(o, v);
                System.out.println("CALL " + a[3] + " t0=" + t0 + " t1=" + now() + " -> " + show(r));
            } catch (InvocationTargetException e) {
                System.out.println("CALL " + a[3] + " t0=" + t0 + " t1=" + now() + " -> EXC " + String.valueOf(e.getCause()).replace('\n', ' '));
            } catch (Throwable e) {
                System.out.println("CALL " + a[3] + " t0=" + t0 + " t1=" + now() + " -> EXC " + e);
            }
        }
    }
}
