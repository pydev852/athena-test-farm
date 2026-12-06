// V6Cli: an app-like network client for ipv6.py, run with app_process as a probe app's uid, so Android routes it and
// Athena sees it as that app:   su <uid> sh -c "CLASSPATH=.../v6cli.dex app_process /system/bin V6Cli <op> ..."
// Ops run at the same time; each prints "V6 <index> ok|fail <ms> <local> <remote> <detail>".
//   tcp,<addr>,<port>            connect, small HTTP request, answer
//   host,<name>,<port>           the same by name: every address in the resolver's order, as an app does
//   res,<name>                   resolve only
//   udp,<addr>,<port>,<size>     one datagram to an echo server, up to three tries
//   udpn,<addr>,<port>,<size>,<n>  n datagrams one after the other on one socket: what became of each
//   udpc,<addr>,<port>           UDP connect() without sending: the address the route would use
//   dns,<server>,<name>,<qtype>  query to port 53, the answer's addresses
//   dl,<addr>,<port>,<bytes>     download; crc32, speed, longest pause between reads
//   ul,<addr>,<port>,<bytes>     upload; the crc32 the server saw
//   quic,<addr>,<port>,<count>,<size>   that many datagrams in each direction, as a QUIC download
//   hold,<addr>,<port>,<secs>,<tcp|udp>   one connection, a message every 250 ms: "H" lines, as for loop
//   race,<addr>,<port>,<secs>,<tcp|udp>   opens a connection every 10 ms and keeps the last 60 as long as the address it gets
//                                is the first one's; once it changes or opening fails, 15 s of messages on all it kept
//   disc,<group>,<port>          a discovery question (SSDP, mDNS, broadcast): which answers come in 3 s
//   slip,<addr>,<port>,<secs>,<tcp|udp>   opens connections as fast as it can, keeps those that open, and asks them at the end
//   storm,<addr>,<port>,<count>,<secs>    that many connects at once, left hanging
//   fire,<addr>,<port>,<count>,<tcp|udp>   sends (or connects) and closes the socket at once: nobody owns it any more
//   loop,<addr>,<port>,<secs>,<tcp|udp> a try every 250 ms: "L <epoch ms> ok|fail <local>" lines
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.Arrays;
import java.util.BitSet;
import java.util.zip.CRC32;

public class V6Cli {
    static final int T = 6000;

    static class Res {
        InetAddress local, remote;
        String detail = "";
    }

    static String a(InetAddress x) { return x == null ? "-" : x.getHostAddress(); }

    static void tcp(Res r, InetAddress to, int port, int timeout) throws Exception {
        r.remote = to;
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(to, port), timeout);
            r.local = s.getLocalAddress();
            s.setSoTimeout(timeout);
            s.getOutputStream().write("GET /x HTTP/1.1\r\nHost: x\r\n\r\n".getBytes());
            byte[] b = new byte[400];
            int n = s.getInputStream().read(b);
            if (n <= 0) throw new Exception("connected, no answer");
            String t = new String(b, 0, n);
            int i = t.indexOf("\r\n\r\n");
            r.detail = i > 0 ? t.substring(i + 4).replace('\n', ' ') : "answer";
        }
    }

    static byte[] query(String name, int type) {
        byte[] q = new byte[name.length() + 18];
        q[0] = 0x55; q[1] = (byte) type; q[2] = 1; q[5] = 1;
        int i = 12;
        for (String l : name.split("\\.")) {
            q[i++] = (byte) l.length();
            for (char c : l.toCharArray()) q[i++] = (byte) c;
        }
        q[++i] = (byte) (type >> 8); q[++i] = (byte) type; q[i + 2] = 1;
        return Arrays.copyOf(q, i + 3);
    }

    static int skip(byte[] b, int i) {
        while (b[i] != 0) {
            if ((b[i] & 0xC0) != 0) return i + 2;
            i += b[i] + 1;
        }
        return i + 1;
    }

    static String answers(byte[] b) throws Exception {
        int n = (b[6] & 255) << 8 | b[7] & 255, i = skip(b, 12) + 4;
        StringBuilder s = new StringBuilder("rcode=" + (b[3] & 15) + " addrs=");
        while (n-- > 0) {
            i = skip(b, i);
            int len = (b[i + 8] & 255) << 8 | b[i + 9] & 255;
            if (len == 4 || len == 16) s.append(a(InetAddress.getByAddress(Arrays.copyOfRange(b, i + 10, i + 10 + len)))).append(',');
            i += 10 + len;
        }
        return s.toString();
    }

    static void udp(Res r, InetAddress to, int port, byte[] out, boolean dns, int tries, int timeout) throws Exception {
        r.remote = to;
        try (DatagramSocket s = new DatagramSocket()) {
            s.connect(new InetSocketAddress(to, port));
            r.local = s.getLocalAddress();
            s.setSoTimeout(timeout);
            for (int i = 0; ; i++) {
                try {
                    s.send(new DatagramPacket(out, out.length));
                    DatagramPacket p = new DatagramPacket(new byte[65535], 65535);
                    s.receive(p);
                    byte[] got = Arrays.copyOf(p.getData(), p.getLength());
                    if (dns) r.detail = answers(got);
                    else if (!Arrays.equals(got, out)) throw new Exception("echo differs, " + got.length + " bytes");
                    return;
                } catch (java.net.SocketTimeoutException e) {
                    if (i + 1 >= tries) throw e;
                }
            }
        }
    }

    static void download(Res r, InetAddress to, int port, long n) throws Exception {
        r.remote = to;
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(to, port), T);
            r.local = s.getLocalAddress();
            s.setSoTimeout(30000);
            s.getOutputStream().write(("GET /blob?n=" + n + " HTTP/1.1\r\nHost: x\r\n\r\n").getBytes());
            InputStream in = s.getInputStream();
            int m = 0;
            while (m < 4) {
                int c = in.read();
                if (c < 0) throw new Exception("no header");
                m = c == (m % 2 == 0 ? '\r' : '\n') ? m + 1 : 0;
            }
            byte[] b = new byte[1 << 18];
            CRC32 crc = new CRC32();
            long got = 0, t0 = System.nanoTime(), last = t0, pause = 0;
            while (got < n) {
                int k = in.read(b);
                if (k < 0) break;
                long t = System.nanoTime();
                pause = Math.max(pause, t - last);
                last = t;
                crc.update(b, 0, k);
                got += k;
            }
            double secs = (System.nanoTime() - t0) / 1e9;
            r.detail = String.format("bytes=%d crc=%08x mbit=%.1f secs=%.1f pause_ms=%d", got, crc.getValue(), got * 8 / 1e6 / secs, secs, pause / 1000000);
            if (got != n) throw new Exception("cut off: " + r.detail);
        }
    }

    static void upload(Res r, InetAddress to, int port, long n) throws Exception {
        r.remote = to;
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(to, port), T);
            r.local = s.getLocalAddress();
            s.setSoTimeout(60000);
            OutputStream o = s.getOutputStream();
            o.write(("POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: " + n + "\r\n\r\n").getBytes());
            byte[] b = new byte[1 << 16];
            for (int i = 0; i < b.length; i++) b[i] = (byte) (i * 31 + (i >> 8));
            CRC32 crc = new CRC32();
            long t0 = System.nanoTime();
            for (long left = n; left > 0; ) {
                int k = (int) Math.min(left, b.length);
                o.write(b, 0, k);
                crc.update(b, 0, k);
                left -= k;
            }
            byte[] a = new byte[400];
            int k = s.getInputStream().read(a);
            String want = n + String.format(" %08x", crc.getValue()), t = k > 0 ? new String(a, 0, k) : "";
            r.detail = String.format("mbit=%.1f", n * 8e3 / (System.nanoTime() - t0));
            if (!t.endsWith(want)) throw new Exception("server saw [" + t.substring(Math.max(0, t.indexOf("\r\n\r\n"))).trim() + "] not [" + want + "]");
        }
    }

    static void quic(Res r, InetAddress to, int port, int count, int size) throws Exception {
        r.remote = to;
        try (DatagramSocket s = new DatagramSocket()) {
            s.setReceiveBufferSize(4 << 20);
            s.connect(new InetSocketAddress(to, port));
            r.local = s.getLocalAddress();
            s.setSoTimeout(3000);
            byte[] dl = ("DL " + count + " " + size).getBytes(), buf = new byte[65535];
            BitSet seen = new BitSet();
            long t0 = System.nanoTime(), end = t0;
            s.send(new DatagramPacket(dl, dl.length));
            try {
                while (seen.cardinality() < count) {
                    DatagramPacket p = new DatagramPacket(buf, buf.length);
                    s.receive(p);
                    end = System.nanoTime();
                    if (p.getLength() == size) seen.set((buf[0] & 255) << 24 | (buf[1] & 255) << 16 | (buf[2] & 255) << 8 | buf[3] & 255);
                }
            } catch (java.net.SocketTimeoutException e) {
                // the rest is lost
            }
            int down = seen.cardinality(), up = 0;
            double secs = Math.max(0.001, (end - t0) / 1e9);
            // Upload: echoed datagrams, 32 under way at a time
            byte[] o = new byte[size];
            s.setSoTimeout(1500);
            for (int i = 0; i < count / 4; i += 32) {
                int k = Math.min(32, count / 4 - i);
                for (int j = 0; j < k; j++) { o[0] = 'E'; o[1] = (byte) j; s.send(new DatagramPacket(o.clone(), size)); }
                try {
                    for (int j = 0; j < k; j++) { DatagramPacket p = new DatagramPacket(buf, buf.length); s.receive(p); if (p.getLength() == size) up++; }
                } catch (java.net.SocketTimeoutException e) {
                    // lost
                }
            }
            r.detail = String.format("down=%d/%d up=%d/%d mbit=%.1f", down, count, up, count / 4, down * (double) size * 8 / 1e6 / secs);
            if (down == 0) throw new Exception("nothing came: " + r.detail);
        }
    }

    static void loop(Res r, InetAddress to, int port, int secs, boolean udp) throws Exception {
        long end = System.currentTimeMillis() + secs * 1000L;
        int ok = 0, n = 0;
        while (System.currentTimeMillis() < end) {
            long t = System.currentTimeMillis();
            Res x = new Res();
            String res;
            try {
                if (udp) udp(x, to, port, ("loop" + t).getBytes(), false, 1, 800);
                else tcp(x, to, port, 800);
                res = "ok"; ok++;
                r.local = x.local;
            } catch (Throwable e) {
                res = "fail";
            }
            n++;
            synchronized (System.out) { System.out.println("L " + t + " " + res + " " + a(x.local) + " " + a(to) + " " + port); System.out.flush(); }
            Thread.sleep(Math.max(20, 250 - (System.currentTimeMillis() - t)));
        }
        r.remote = to;
        r.detail = ok + "/" + n;
    }

    /** A connection that is kept: UDP, or TCP to the server's echo. */
    static class Kept {
        final boolean udp;
        DatagramSocket u;
        Socket t;

        Kept(InetAddress to, int port, boolean udp, int timeout) throws Exception {
            this.udp = udp;
            if (udp) {
                u = new DatagramSocket();
                u.connect(new InetSocketAddress(to, port));
                u.setSoTimeout(timeout);
            } else {
                t = new Socket();
                t.connect(new InetSocketAddress(to, port), timeout);
                t.setSoTimeout(timeout);
                t.setTcpNoDelay(true);
            }
        }

        InetAddress local() { return udp ? u.getLocalAddress() : t.getLocalAddress(); }

        int port() { return udp ? u.getLocalPort() : t.getLocalPort(); }

        void ask(int n) throws Exception {
            byte[] b = String.format("ECHO%08d", n).getBytes();
            if (udp) {
                u.send(new DatagramPacket(b, b.length));
                DatagramPacket p = new DatagramPacket(new byte[100], 100);
                u.receive(p);
            } else {
                t.getOutputStream().write(b);
                byte[] a = new byte[12];
                for (int i = 0, k; i < 12; i += k) if ((k = t.getInputStream().read(a, i, 12 - i)) < 0) throw new Exception("closed");
            }
        }

        void close() {
            try { if (udp) u.close(); else t.close(); } catch (Exception e) { /* gone already */ }
        }
    }

    static void hold(Res r, InetAddress to, int port, int secs, boolean udp) throws Exception {
        Kept k = new Kept(to, port, udp, 1000);
        r.remote = to;
        r.local = k.local();
        int from = k.port(), ok = 0, n = 0;
        long end = System.currentTimeMillis() + secs * 1000L;
        while (System.currentTimeMillis() < end) {
            long t = System.currentTimeMillis();
            String res;
            try {
                k.ask(n);
                res = "ok"; ok++;
            } catch (Throwable e) {
                res = "fail";
            }
            n++;
            synchronized (System.out) { System.out.println("H " + t + " " + res + " " + a(r.local) + " " + from + " " + port); System.out.flush(); }
            Thread.sleep(Math.max(20, 250 - (System.currentTimeMillis() - t)));
        }
        r.detail = ok + "/" + n;
    }

    static void race(Res r, InetAddress to, int port, int secs, boolean udp) throws Exception {
        java.util.ArrayDeque<Kept> kept = new java.util.ArrayDeque<>();
        long end = System.currentTimeMillis() + secs * 1000L, changed = 0;
        InetAddress first = null;
        int opened = 0;
        while (System.currentTimeMillis() < end) {
            try {
                Kept k = new Kept(to, port, udp, 400);
                if (first == null) first = k.local();
                if (!k.local().equals(first)) { k.close(); changed = System.currentTimeMillis(); break; }
                opened++;
                kept.add(k);
                if (kept.size() > 60) kept.removeFirst().close();
            } catch (Exception e) {
                if (first != null) { changed = System.currentTimeMillis(); break; }
            }
            Thread.sleep(10);
        }
        r.remote = to;
        r.local = first;
        int alive = 0;
        StringBuilder ports = new StringBuilder();
        long t0 = System.currentTimeMillis();
        for (int round = 0; round < 15; round++) {
            alive = 0;
            ports.setLength(0);
            for (Kept k : kept) {
                boolean good = false;
                try { if (udp) k.u.setSoTimeout(15); else k.t.setSoTimeout(15); k.ask(round); good = true; } catch (Exception e) { /* cut off */ }
                if (good) { alive++; ports.append(k.port()).append(','); }
            }
            synchronized (System.out) { System.out.println("R " + System.currentTimeMillis() + " alive " + alive + "/" + kept.size() + " " + port); System.out.flush(); }
            Thread.sleep(Math.max(10, 1000 * (round + 1) - (System.currentTimeMillis() - t0)));
        }
        r.detail = "opened=" + opened + " changed=" + changed + " alive=" + alive + "/" + kept.size() + " ports=" + ports;
        if (changed == 0) throw new Exception("nothing changed: " + r.detail);
    }

    static void run(Res r, String[] p) throws Exception {
        switch (p[0]) {
            case "tcp": tcp(r, InetAddress.getByName(p[1]), Integer.parseInt(p[2]), T); break;
            case "host": {
                InetAddress[] all = InetAddress.getAllByName(p[1]);
                StringBuilder s = new StringBuilder();
                for (InetAddress x : all) s.append(a(x)).append(',');
                Exception last = null;
                for (InetAddress x : all) {
                    try {
                        tcp(r, x, Integer.parseInt(p[2]), T);
                        r.detail += " addrs=" + s;
                        return;
                    } catch (Exception e) {
                        last = e;
                    }
                }
                throw new Exception(last + " addrs=" + s);
            }
            case "res": {
                StringBuilder s = new StringBuilder("addrs=");
                for (InetAddress x : InetAddress.getAllByName(p[1])) s.append(a(x)).append(',');
                r.detail = s.toString();
                break;
            }
            case "udp": {
                byte[] b = new byte[Integer.parseInt(p[3])];
                for (int i = 0; i < b.length; i++) b[i] = (byte) (i * 7 + 1);
                udp(r, InetAddress.getByName(p[1]), Integer.parseInt(p[2]), b, false, 3, 2000);
                break;
            }
            case "udpn": {
                byte[] b = new byte[Integer.parseInt(p[3])];
                int n = Integer.parseInt(p[4]), ok = 0;
                StringBuilder out = new StringBuilder();
                r.remote = InetAddress.getByName(p[1]);
                try (DatagramSocket s = new DatagramSocket()) {
                    s.connect(new InetSocketAddress(r.remote, Integer.parseInt(p[2])));
                    r.local = s.getLocalAddress();
                    s.setSoTimeout(1500);
                    for (int i = 0; i < n; i++) {
                        String x;
                        Arrays.fill(b, (byte) (i + 1));
                        try {
                            s.send(new DatagramPacket(b, b.length));
                            DatagramPacket d = new DatagramPacket(new byte[65535], 65535);
                            s.receive(d);
                            x = Arrays.equals(Arrays.copyOf(d.getData(), d.getLength()), b) ? "echo" : "wrong" + d.getLength();
                            if (x.equals("echo")) ok++;
                        } catch (Exception e) {
                            java.util.regex.Matcher m = java.util.regex.Pattern.compile("(sendto|recvfrom) failed: (E\\w+)").matcher(e.toString());
                            x = m.find() ? m.group(1) + "-" + m.group(2) : e.getClass().getSimpleName();
                        }
                        out.append(x).append(' ');
                    }
                }
                r.detail = ok + "/" + n + " " + out;
                if (ok == 0) throw new Exception(r.detail);
                break;
            }
            case "udpc":
                try (DatagramSocket s = new DatagramSocket()) {
                    r.remote = InetAddress.getByName(p[1]);
                    s.connect(new InetSocketAddress(r.remote, Integer.parseInt(p[2])));
                    r.local = s.getLocalAddress();
                    if (!s.isConnected() || r.local.isAnyLocalAddress()) throw new Exception("not connected");
                }
                break;
            case "dns": udp(r, InetAddress.getByName(p[1]), 53, query(p[2], Integer.parseInt(p[3])), true, 2, 3000); break;
            case "dl": download(r, InetAddress.getByName(p[1]), Integer.parseInt(p[2]), Long.parseLong(p[3])); break;
            case "ul": upload(r, InetAddress.getByName(p[1]), Integer.parseInt(p[2]), Long.parseLong(p[3])); break;
            case "quic": quic(r, InetAddress.getByName(p[1]), Integer.parseInt(p[2]), Integer.parseInt(p[3]), Integer.parseInt(p[4])); break;
            case "disc": {
                r.remote = InetAddress.getByName(p[1]);
                try (java.net.MulticastSocket s = new java.net.MulticastSocket()) {
                    s.setBroadcast(true);
                    byte[] b = ("M-SEARCH " + p[2]).getBytes();
                    s.send(new DatagramPacket(b, b.length, r.remote, Integer.parseInt(p[2])));
                    java.util.TreeSet<String> got = new java.util.TreeSet<>();
                    long end = System.currentTimeMillis() + 3000;
                    while (System.currentTimeMillis() < end) {
                        s.setSoTimeout((int) Math.max(1, end - System.currentTimeMillis()));
                        DatagramPacket d = new DatagramPacket(new byte[200], 200);
                        try { s.receive(d); } catch (java.net.SocketTimeoutException e) { break; }
                        got.add(new String(d.getData(), 0, Math.min(5, d.getLength())).trim() + "@" + a(d.getAddress()));
                    }
                    r.detail = got.toString();
                    if (got.isEmpty()) throw new Exception("no answer");
                }
                break;
            }
            case "slip": {
                InetAddress to = InetAddress.getByName(p[1]);
                int port = Integer.parseInt(p[2]), n = 0, alive = 0;
                boolean udp = p[4].equals("udp");
                long end = System.currentTimeMillis() + Integer.parseInt(p[3]) * 1000L;
                java.util.ArrayList<Kept> kept = new java.util.ArrayList<>();
                while (System.currentTimeMillis() < end) {
                    n++;
                    Kept k = null;
                    try {
                        k = new Kept(to, port, udp, 60);
                        // A UDP socket opens without a packet: only an answer counts
                        if (udp) k.ask(n);
                        if (kept.size() < 200) kept.add(k); else k.close();
                    } catch (Exception e) {
                        if (k != null) k.close();
                    }
                    Thread.sleep(2);
                }
                StringBuilder s = new StringBuilder();
                for (Kept k : kept) {
                    s.append(a(k.local())).append(':').append(k.port());
                    try { if (udp) k.u.setSoTimeout(500); else k.t.setSoTimeout(500); k.ask(1); alive++; s.append("(alive)"); } catch (Exception e) { /* cut off */ }
                    s.append(' ');
                }
                r.remote = to;
                r.detail = "tries=" + n + " opened=" + kept.size() + " alive=" + alive + " " + s.substring(0, Math.min(300, s.length()));
                break;
            }
            case "storm": {
                InetAddress to = InetAddress.getByName(p[1]);
                java.util.ArrayList<java.nio.channels.SocketChannel> all = new java.util.ArrayList<>();
                int bad = 0;
                for (int i = 0; i < Integer.parseInt(p[3]); i++) {
                    try {
                        java.nio.channels.SocketChannel c = java.nio.channels.SocketChannel.open();
                        c.configureBlocking(false);
                        c.connect(new InetSocketAddress(to, Integer.parseInt(p[2])));
                        all.add(c);
                    } catch (Exception e) {
                        bad++;
                    }
                }
                Thread.sleep(Integer.parseInt(p[4]) * 1000L);
                r.remote = to;
                r.detail = "hanging=" + all.size() + " refused=" + bad;
                break;
            }
            case "fire": {
                r.remote = InetAddress.getByName(p[1]);
                InetSocketAddress to = new InetSocketAddress(r.remote, Integer.parseInt(p[2]));
                int n = Integer.parseInt(p[3]), sent = 0;
                for (int i = 0; i < n; i++) {
                    try {
                        if (p[4].equals("udp")) {
                            byte[] b = String.format("FIRE%08d", i).getBytes();
                            try (DatagramSocket s = new DatagramSocket()) { s.send(new DatagramPacket(b, b.length, to)); }
                        } else {
                            java.nio.channels.SocketChannel c = java.nio.channels.SocketChannel.open();
                            c.configureBlocking(false);
                            c.connect(to);
                            c.close();
                        }
                        sent++;
                    } catch (Exception e) {
                        r.detail = e + " ";
                    }
                    Thread.sleep(10);
                }
                r.detail += "sent=" + sent + "/" + n;
                break;
            }
            case "hold": hold(r, InetAddress.getByName(p[1]), Integer.parseInt(p[2]), Integer.parseInt(p[3]), p[4].equals("udp")); break;
            case "race": race(r, InetAddress.getByName(p[1]), Integer.parseInt(p[2]), Integer.parseInt(p[3]), p[4].equals("udp")); break;
            case "loop": loop(r, InetAddress.getByName(p[1]), Integer.parseInt(p[2]), Integer.parseInt(p[3]), p[4].equals("udp")); break;
            default: throw new Exception("unknown op");
        }
    }

    public static void main(String[] ops) throws Exception {
        Thread[] t = new Thread[ops.length];
        for (int i = 0; i < ops.length; i++) {
            final int k = i;
            t[i] = new Thread(() -> {
                Res r = new Res();
                long t0 = System.nanoTime();
                String res = "ok";
                try {
                    run(r, ops[k].split(","));
                } catch (Throwable e) {
                    res = "fail";
                    r.detail = e.toString().replaceAll("\\s+", " ");
                }
                synchronized (System.out) {
                    System.out.println("V6 " + k + " " + res + " " + (System.nanoTime() - t0) / 1000000 + " " + a(r.local) + " " + a(r.remote) + " " + r.detail);
                    System.out.flush();
                }
            });
            t[i].start();
        }
        for (Thread x : t) x.join();
        System.out.println("V6 done");
        System.exit(0);
    }
}
