// Dq: DNS and network facts as the shell uid (what a Shizuku user service sees), for scripts/adbprobe.sh.
//   CLASSPATH=/data/local/tmp/ab/dq.dex app_process /system/bin Dq <cmd> [args] [<cmd> [args]] ...
// Commands (run in order, one output line each, prefixed "DQ"):
//   resolve <host>              InetAddress.getAllByName (Android's resolver, through netd's dnsproxyd); ok|fail ms=
//   wait <host> <substr> <ms>   resolve every 500 ms until the answer contains <substr> or <ms> pass; prints ms to match
//   net                         active network: netId, iface, DNS servers, isPrivateDnsActive, PrivateDnsServerName,
//                               transports/VALIDATED, routes (all through IConnectivityManager, reflection only)
//   nets                        the same for every network
//   svc <name>                  ServiceManager.getService(name) -> found|null|exception
//   bind <tcp|udp> <port>       bind 0.0.0.0:<port> (ServerSocket / DatagramSocket) -> ok|fail
import java.lang.reflect.Method;
import java.net.InetAddress;

public class Dq {
    static Object cm;

    static Method find(Object o, String name) {
        Method best = null;
        for (Method m : o.getClass().getMethods())
            if (m.getName().equals(name) && (best == null || m.getParameterTypes().length > best.getParameterTypes().length)) best = m;
        return best;
    }

    static Object call(Object o, String name, Object first) throws Throwable {
        Method m = find(o, name);
        if (m == null) return null;
        Class<?>[] p = m.getParameterTypes();
        Object[] a = new Object[p.length];
        for (int i = 0; i < p.length; i++) {
            if (i == 0 && first != null) a[i] = first;
            else if (p[i] == String.class) a[i] = (i == 1) ? "com.android.shell" : null;
            else if (p[i] == int.class) a[i] = 0;
            else if (p[i] == boolean.class) a[i] = false;
            else a[i] = null;
        }
        try {
            return m.invoke(o, a);
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw e.getCause();
        }
    }

    static String resolve(String h) {
        try {
            InetAddress.class.getMethod("clearDnsCache").invoke(null);
        } catch (Throwable ignored) {
        }
        long t = System.nanoTime();
        try {
            InetAddress[] r = InetAddress.getAllByName(h);
            StringBuilder s = new StringBuilder();
            for (InetAddress x : r) s.append(x.getHostAddress()).append(',');
            return "ok ms=" + (System.nanoTime() - t) / 1000000 + " " + s;
        } catch (Throwable e) {
            return "fail ms=" + (System.nanoTime() - t) / 1000000 + " " + e;
        }
    }

    static String describe(Object net) {
        if (net == null) return "none";
        StringBuilder s = new StringBuilder("netId=" + net);
        try {
            Object lp = call(cm, "getLinkProperties", net);
            if (lp != null) {
                s.append(" iface=").append(lp.getClass().getMethod("getInterfaceName").invoke(lp));
                s.append(" dns=").append(lp.getClass().getMethod("getDnsServers").invoke(lp));
                s.append(" privDnsActive=").append(lp.getClass().getMethod("isPrivateDnsActive").invoke(lp));
                s.append(" privDnsName=").append(lp.getClass().getMethod("getPrivateDnsServerName").invoke(lp));
                s.append(" routes=").append(String.valueOf(lp.getClass().getMethod("getRoutes").invoke(lp)).replace(' ', '_'));
            }
        } catch (Throwable e) {
            s.append(" lp=").append(e);
        }
        try {
            Object nc = call(cm, "getNetworkCapabilities", net);
            String c = String.valueOf(nc);
            int i = c.indexOf("Transports:");
            int j = c.indexOf("LinkUpBandwidth");
            s.append(" caps=").append((i >= 0 ? c.substring(i, j > i ? j : Math.min(c.length(), i + 300)) : c).replace(' ', '_'));
        } catch (Throwable e) {
            s.append(" caps=").append(e);
        }
        return s.toString();
    }

    public static void main(String[] a) throws Throwable {
        Class<?> sm = Class.forName("android.os.ServiceManager");
        Object b = sm.getMethod("getService", String.class).invoke(null, "connectivity");
        cm = Class.forName("android.net.IConnectivityManager$Stub").getMethod("asInterface", Class.forName("android.os.IBinder")).invoke(null, b);
        for (int i = 0; i < a.length; i++) {
            String c = a[i];
            if (c.equals("resolve")) {
                String h = a[++i];
                System.out.println("DQ resolve " + h + " " + resolve(h));
            } else if (c.equals("wait")) {
                String h = a[++i], want = a[++i];
                long max = Long.parseLong(a[++i]), t0 = System.currentTimeMillis();
                String r = "";
                int n = 0;
                while (System.currentTimeMillis() - t0 < max) {
                    r = resolve(h);
                    n++;
                    if (r.contains(want)) break;
                    Thread.sleep(500);
                }
                long dt = System.currentTimeMillis() - t0;
                System.out.println("DQ wait " + h + " want=" + want + (r.contains(want) ? " matched" : " timeout") + " after_ms=" + dt + " tries=" + n + " last=" + r);
            } else if (c.equals("net")) {
                Object net = null;
                try {
                    net = call(cm, "getActiveNetwork", null);
                } catch (Throwable e) {
                    System.out.println("DQ net error " + e);
                }
                System.out.println("DQ net active " + describe(net));
            } else if (c.equals("nets")) {
                Object[] all = (Object[]) call(cm, "getAllNetworks", null);
                for (Object n : all) System.out.println("DQ nets " + describe(n));
            } else if (c.equals("bind")) {
                String k = a[++i];
                int port = Integer.parseInt(a[++i]);
                try {
                    if (k.equals("tcp")) new java.net.ServerSocket(port).close();
                    else new java.net.DatagramSocket(port).close();
                    System.out.println("DQ bind " + k + " " + port + " ok");
                } catch (Throwable e) {
                    System.out.println("DQ bind " + k + " " + port + " fail " + e);
                }
            } else if (c.equals("svc")) {
                String n = a[++i];
                try {
                    Object x = sm.getMethod("getService", String.class).invoke(null, n);
                    System.out.println("DQ svc " + n + " " + (x == null ? "null" : "found"));
                } catch (Throwable e) {
                    System.out.println("DQ svc " + n + " exception " + (e.getCause() != null ? e.getCause() : e));
                }
            }
        }
    }
}
