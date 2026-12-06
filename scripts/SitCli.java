// SitCli: what casting, smart-home and file-sharing apps do on a Wi-Fi, for situations.py; run like V6Cli under an app's
// uid. One line per op: "S <index> ok|fail <detail>".
//   mc,<addr>,<port>,<iface|->   a datagram to a multicast or broadcast address; ok = somebody answered
//   fan,<addr>,<port>,<n>        one socket to n servers at once, as a game's server list; ok = all answered
//   ans,<port>,<secs>            TCP server: ok = a client got in
//   uans,<port>,<secs>           UDP server: answers what comes in; ok = something came in
import java.net.*;

public class SitCli {
    static String run(String[] p) throws Exception {
        switch (p[0]) {
            case "mc":
                try (MulticastSocket s = new MulticastSocket()) {
                    s.setBroadcast(true);
                    s.setTimeToLive(4);
                    if (!p[3].equals("-")) s.setNetworkInterface(NetworkInterface.getByName(p[3]));
                    s.setSoTimeout(1500);
                    byte[] b = ("M-SEARCH " + p[1]).getBytes();
                    SocketException refused = null;
                    for (int i = 0; i < 3; i++) {
                        try {
                            s.send(new DatagramPacket(b, b.length, InetAddress.getByName(p[1]), Integer.parseInt(p[2])));
                            DatagramPacket r = new DatagramPacket(new byte[2000], 2000);
                            s.receive(r);
                            return "answer from " + r.getAddress().getHostAddress();
                        } catch (SocketTimeoutException e) {
                            // try again
                        }
                    }
                    throw new Exception("no answer");
                }
            case "fan":
                try (DatagramSocket s = new DatagramSocket()) {
                    int n = Integer.parseInt(p[3]), port = Integer.parseInt(p[2]);
                    s.setSoTimeout(2500);
                    for (int i = 0; i < n; i++) s.send(new DatagramPacket(new byte[]{'q', (byte) i}, 2, InetAddress.getByName(p[1]), port + i));
                    java.util.BitSet got = new java.util.BitSet();
                    try {
                        while (got.cardinality() < n) {
                            DatagramPacket r = new DatagramPacket(new byte[100], 100);
                            s.receive(r);
                            got.set(r.getPort() - port);
                        }
                    } catch (SocketTimeoutException e) {
                        throw new Exception(got.cardinality() + "/" + n + " answered: " + got);
                    }
                    return n + "/" + n;
                }
            case "ans":
                try (ServerSocket s = new ServerSocket(Integer.parseInt(p[1]))) {
                    s.setSoTimeout(Integer.parseInt(p[2]) * 1000);
                    try (Socket c = s.accept()) {
                        c.getOutputStream().write("hello\n".getBytes());
                        c.getOutputStream().flush();
                        Thread.sleep(500);
                        return "client " + c.getRemoteSocketAddress();
                    }
                }
            case "uans":
                try (DatagramSocket s = new DatagramSocket(Integer.parseInt(p[1]))) {
                    long end = System.currentTimeMillis() + Integer.parseInt(p[2]) * 1000L;
                    String from = null;
                    while (System.currentTimeMillis() < end) {
                        s.setSoTimeout((int) Math.max(1, end - System.currentTimeMillis()));
                        DatagramPacket r = new DatagramPacket(new byte[2000], 2000);
                        try {
                            s.receive(r);
                        } catch (SocketTimeoutException e) {
                            break;
                        }
                        from = r.getSocketAddress().toString();
                        s.send(new DatagramPacket(r.getData(), r.getLength(), r.getSocketAddress()));
                    }
                    if (from == null) throw new Exception("nothing came in");
                    return "from " + from;
                }
        }
        throw new Exception("unknown op");
    }

    public static void main(String[] ops) throws Exception {
        Thread[] t = new Thread[ops.length];
        for (int i = 0; i < ops.length; i++) {
            final int k = i;
            t[i] = new Thread(() -> {
                String r;
                try {
                    r = "ok " + run(ops[k].split(","));
                } catch (Throwable e) {
                    r = "fail " + e;
                }
                synchronized (System.out) { System.out.println("S " + k + " " + r.replaceAll("\\s+", " ")); System.out.flush(); }
            });
            t[i].start();
        }
        for (Thread x : t) x.join();
        System.exit(0);
    }
}
