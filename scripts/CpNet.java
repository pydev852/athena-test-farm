// CpNet: an app-like network client for captive.py, run with app_process as the shell uid (so its traffic follows the
// default network, i.e. Athena's VPN when it is up), or bound to one network:
//   CLASSPATH=/data/local/tmp/cp/cpnet.dex app_process /system/bin CpNet [-net <netId>] [-t <ms>] <cmd> ...
// cmds (any number, run in order):
//   resolve <host>       InetAddress.getAllByName (Android's resolver: the VPN's DNS, or the network's with -net)
//   get <url>            HttpURLConnection GET, redirects not followed; status, Location, first 120 bytes of the body
//   report <netId>       ConnectivityManager.reportNetworkConnectivity(network, false): NetworkMonitor re-evaluates it
// One output line per command: "CPNET <cmd> <arg> ok|fail ms=<ms> <details>". Reflection only for hidden APIs.
import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;

public class CpNet {
    static Object net = null;
    static int timeout = 8000;

    static Object network(int id) throws Exception {
        Class<?> c = Class.forName("android.net.Network");
        Constructor<?> k = c.getDeclaredConstructor(int.class);
        k.setAccessible(true);
        return k.newInstance(id);
    }

    static String clean(String s) {
        return s == null ? "" : s.replaceAll("[\\r\\n\\t]+", " ").trim();
    }

    public static void main(String[] a) {
        int i = 0;
        try {
            while (i < a.length && a[i].startsWith("-")) {
                if (a[i].equals("-net")) net = network(Integer.parseInt(a[++i]));
                else if (a[i].equals("-t")) timeout = Integer.parseInt(a[++i]);
                i++;
            }
        } catch (Throwable t) {
            System.out.println("CPNET args fail " + t);
            return;
        }
        for (; i + 1 < a.length; i += 2) {
            String cmd = a[i], arg = a[i + 1];
            long t0 = System.nanoTime();
            String res;
            try {
                if (cmd.equals("resolve")) {
                    InetAddress[] r = net != null
                            ? (InetAddress[]) net.getClass().getMethod("getAllByName", String.class).invoke(net, arg)
                            : InetAddress.getAllByName(arg);
                    StringBuilder sb = new StringBuilder();
                    for (InetAddress x : r) sb.append(sb.length() > 0 ? "," : "").append(x.getHostAddress());
                    res = "ok addrs=" + sb;
                } else if (cmd.equals("get")) {
                    URL u = new URL(arg);
                    HttpURLConnection c = (HttpURLConnection) (net != null
                            ? net.getClass().getMethod("openConnection", URL.class).invoke(net, u) : u.openConnection());
                    c.setInstanceFollowRedirects(false);
                    c.setConnectTimeout(timeout);
                    c.setReadTimeout(timeout);
                    c.setUseCaches(false);
                    c.setRequestProperty("User-Agent", "CpNet/1 (captive.py VPN client)");
                    int code = c.getResponseCode();
                    String loc = c.getHeaderField("Location");
                    byte[] b = new byte[120];
                    int n = 0;
                    try {
                        InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
                        if (in != null) {
                            int k;
                            while (n < b.length && (k = in.read(b, n, b.length - n)) > 0) n += k;
                            in.close();
                        }
                    } catch (Throwable t) {
                        // body optional
                    }
                    c.disconnect();
                    res = "ok status=" + code + " location=" + clean(loc) + " body=" + clean(new String(b, 0, n, "UTF-8"));
                } else if (cmd.equals("report")) {
                    Object nw = network(Integer.parseInt(arg));
                    Object b = Class.forName("android.os.ServiceManager").getMethod("getService", String.class).invoke(null, "connectivity");
                    Object cs = Class.forName("android.net.IConnectivityManager$Stub").getMethod("asInterface",
                            Class.forName("android.os.IBinder")).invoke(null, b);
                    Method m = null;
                    for (Method x : cs.getClass().getMethods()) if (x.getName().equals("reportNetworkConnectivity")) m = x;
                    if (m == null) throw new Exception("no reportNetworkConnectivity");
                    m.invoke(cs, nw, false);
                    res = "ok reported";
                } else {
                    res = "fail unknown command";
                }
            } catch (Throwable t) {
                Throwable c = t.getCause() != null && t instanceof java.lang.reflect.InvocationTargetException ? t.getCause() : t;
                res = "fail " + clean(c.toString());
            }
            System.out.println("CPNET " + cmd + " " + arg + " " + res.replaceFirst("^(ok|fail)", "$1 ms=" + (System.nanoTime() - t0) / 1000000));
        }
    }
}
