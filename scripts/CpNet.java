// CpNet: an app-like network client for captive.py, run with app_process as the shell uid (so its traffic follows the
// default network, i.e. Athena's VPN when it is up), or bound to one network:
//   CLASSPATH=/data/local/tmp/cp/cpnet.dex app_process /system/bin CpNet [-net <netId>] [-t <ms>] <cmd> ...
// cmds (any number, run in order):
//   resolve <host>       InetAddress.getAllByName (Android's resolver: the VPN's DNS, or the network's with -net)
//   get <url>            HttpURLConnection GET, redirects not followed; status, Location, first 120 bytes of the body
//   report <netId>       reportNetworkConnectivity(network, true): NetworkMonitor re-evaluates an unvalidated network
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

    /** GET over a socket bound to the network (Network.openConnection needs a ConnectivityManager in the process) */
    static String rawGet(URL u) throws Exception {
        String host = u.getHost();
        boolean tls = u.getProtocol().equals("https");
        int port = u.getPort() > 0 ? u.getPort() : (tls ? 443 : 80);
        InetAddress[] r = (InetAddress[]) net.getClass().getMethod("getAllByName", String.class).invoke(net, host);
        java.net.Socket s = new java.net.Socket();
        net.getClass().getMethod("bindSocket", java.net.Socket.class).invoke(net, s);
        s.connect(new java.net.InetSocketAddress(r[0], port), timeout);
        s.setSoTimeout(timeout);
        if (tls) s = ((javax.net.ssl.SSLSocketFactory) javax.net.ssl.SSLSocketFactory.getDefault()).createSocket(s, host, port, true);
        String path = u.getFile().isEmpty() ? "/" : u.getFile();
        s.getOutputStream().write(("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: CpNet/1 (bound)\r\nConnection: close\r\n\r\n").getBytes("UTF-8"));
        InputStream in = s.getInputStream();
        byte[] b = new byte[4096];
        int n = 0, k;
        while (n < b.length && (k = in.read(b, n, b.length - n)) > 0) n += k;
        s.close();
        String t = new String(b, 0, n, "UTF-8");
        int he = t.indexOf("\r\n\r\n");
        String head = he >= 0 ? t.substring(0, he) : t, body = he >= 0 ? t.substring(he + 4) : "";
        String[] lines = head.split("\r\n");
        String code = lines[0].split(" ").length > 1 ? lines[0].split(" ")[1] : "?";
        String loc = "";
        for (String l : lines) if (l.toLowerCase().startsWith("location:")) loc = l.substring(9).trim();
        return "ok status=" + code + " location=" + clean(loc) + " body=" + clean(body.length() > 120 ? body.substring(0, 120) : body) + " addr=" + r[0].getHostAddress();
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
                } else if (cmd.equals("get") && net != null) {
                    res = rawGet(new URL(arg));
                } else if (cmd.equals("get")) {
                    URL u = new URL(arg);
                    HttpURLConnection c = (HttpURLConnection) u.openConnection();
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
                    // "has connectivity" = true: ConnectivityService only re-validates when the report differs from the
                    // network's validated state, so true makes NetworkMonitor probe an unvalidated (captive) network again
                    m.invoke(cs, nw, true);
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
