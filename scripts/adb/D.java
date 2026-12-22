package org.athenafarm.dv;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.provider.Settings;
import android.system.OsConstants;
import android.util.Log;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;

// A DNS-only VPN for adbprobe.sh (the "VPN-lite" next to a Shizuku firewall): the tun gets 10.111.0.2/32, one route
// (10.111.0.53/32) and DNS server 10.111.0.53, so only DNS enters the tun and every other packet uses the normal network.
// Blocked names (example.org, *.doubleclick.net, pagead2.googlesyndication.com) get A 10.111.0.99 (a sentinel that shows
// this VPN answered) or an empty AAAA; other UDP queries go to 8.8.8.8:53 on a protected socket. TCP is counted and dropped.
// Intents (am startservice -n <pkg>/org.athenafarm.dv.D):
//   default action: start; --ez v6 true = Builder.allowFamily(AF_INET6)
//   -a stop
//   -a pdns --es mode <m> [--es host <h>]: writes Settings.Global private_dns_* from the app (needs WRITE_SECURE_SETTINGS)
// Log tag FarmDnsVpn.
public class D extends VpnService implements Runnable {
    static final String T = "FarmDnsVpn";
    ParcelFileDescriptor fd;
    Thread th;
    volatile int q, blocked, fwd, tcp, v6, other;

    @Override
    public int onStartCommand(Intent i, int flags, int id) {
        String act = i == null ? null : i.getAction();
        try {
            if ("pdns".equals(act)) {
                String host = i.getStringExtra("host"), mode = i.getStringExtra("mode");
                try {
                    if (host != null) Settings.Global.putString(getContentResolver(), "private_dns_specifier", host);
                    Settings.Global.putString(getContentResolver(), "private_dns_mode", mode);
                    Log.i(T, "pdns written mode=" + mode + " host=" + host);
                } catch (Throwable e) {
                    Log.i(T, "pdns failed " + e);
                }
                return START_NOT_STICKY;
            }
            close();
            if ("stop".equals(act)) {
                stopSelf();
                return START_NOT_STICKY;
            }
            Intent p = VpnService.prepare(this);
            Builder b = new Builder().addAddress("10.111.0.2", 32).addRoute("10.111.0.53", 32).addDnsServer("10.111.0.53")
                    .setSession(getPackageName()).setBlocking(true);
            boolean six = i != null && i.getBooleanExtra("v6", false);
            if (six) b.allowFamily(OsConstants.AF_INET6);
            fd = b.establish();
            Log.i(T, getPackageName() + " start consentNeeded=" + (p != null) + " v6=" + six + " established=" + (fd != null));
            if (fd != null) {
                th = new Thread(this, "dv");
                th.start();
            }
        } catch (Throwable e) {
            Log.i(T, getPackageName() + " start failed " + e);
        }
        return START_NOT_STICKY;
    }

    void close() {
        try {
            if (fd != null) fd.close();
        } catch (Exception ignored) {
        }
        fd = null;
    }

    @Override
    public void onRevoke() {
        Log.i(T, getPackageName() + " revoked");
        close();
        super.onRevoke();
    }

    static boolean isBlocked(String n) {
        n = n.toLowerCase();
        return n.equals("example.org") || n.equals("doubleclick.net") || n.endsWith(".doubleclick.net") || n.equals("pagead2.googlesyndication.com");
    }

    static int u16(byte[] b, int o) {
        return ((b[o] & 0xff) << 8) | (b[o + 1] & 0xff);
    }

    static void p16(byte[] b, int o, int v) {
        b[o] = (byte) (v >> 8);
        b[o + 1] = (byte) v;
    }

    // Wraps a DNS payload into IPv4/UDP, reply direction of the query packet q (IPv4 header length ihl).
    static byte[] reply(byte[] q, int ihl, byte[] dns, int len) {
        byte[] r = new byte[20 + 8 + len];
        r[0] = 0x45;
        p16(r, 2, r.length);
        r[8] = 64;
        r[9] = 17;
        System.arraycopy(q, 16, r, 12, 4);
        System.arraycopy(q, 12, r, 16, 4);
        int s = 0;
        for (int k = 0; k < 20; k += 2) s += u16(r, k);
        while ((s >> 16) != 0) s = (s & 0xffff) + (s >> 16);
        p16(r, 10, ~s & 0xffff);
        p16(r, 20, u16(q, ihl + 2));
        p16(r, 22, u16(q, ihl));
        p16(r, 24, 8 + len);
        System.arraycopy(dns, 0, r, 28, len);
        return r;
    }

    @Override
    public void run() {
        ParcelFileDescriptor f = fd;
        byte[] buf = new byte[32767];
        try (FileInputStream in = new FileInputStream(f.getFileDescriptor());
             FileOutputStream out = new FileOutputStream(f.getFileDescriptor());
             DatagramSocket up = new DatagramSocket()) {
            protect(up);
            up.setSoTimeout(3000);
            InetAddress upstream = InetAddress.getByName("8.8.8.8");
            while (fd == f) {
                int n = in.read(buf);
                if (n <= 0) continue;
                int ver = (buf[0] >> 4) & 0xf;
                if (ver == 6) {
                    v6++;
                    Log.i(T, "v6 packet next=" + (buf[6] & 0xff) + " n=" + v6);
                    continue;
                }
                if (ver != 4) continue;
                int ihl = (buf[0] & 0xf) * 4, proto = buf[9] & 0xff;
                if (proto == 6) {
                    tcp++;
                    Log.i(T, "tcp dport=" + u16(buf, ihl + 2) + " dropped n=" + tcp);
                    continue;
                }
                if (proto != 17 || u16(buf, ihl + 2) != 53) {
                    other++;
                    Log.i(T, "other proto=" + proto + " n=" + other);
                    continue;
                }
                int d = ihl + 8, dl = n - d;
                StringBuilder name = new StringBuilder();
                int o = d + 12;
                while (o < n && buf[o] != 0) {
                    int l = buf[o] & 0xff;
                    if (name.length() > 0) name.append('.');
                    name.append(new String(buf, o + 1, l, "US-ASCII"));
                    o += l + 1;
                }
                int qtype = u16(buf, o + 1);
                int qend = o + 5;
                q++;
                byte[] dns = new byte[512];
                int len;
                if (isBlocked(name.toString())) {
                    blocked++;
                    len = qend - d;
                    System.arraycopy(buf, d, dns, 0, len);
                    dns[2] = (byte) 0x81;
                    dns[3] = (byte) 0x80;
                    p16(dns, 6, 0);
                    p16(dns, 8, 0);
                    p16(dns, 10, 0);
                    if (qtype == 1) {
                        p16(dns, 6, 1);
                        byte[] ans = {(byte) 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 10, 111, 0, 99};
                        System.arraycopy(ans, 0, dns, len, ans.length);
                        len += ans.length;
                    }
                    Log.i(T, "q " + name + " type=" + qtype + " blocked n=" + q);
                } else {
                    up.send(new DatagramPacket(buf, d, dl, upstream, 53));
                    DatagramPacket p = new DatagramPacket(dns, dns.length);
                    try {
                        up.receive(p);
                    } catch (Exception e) {
                        Log.i(T, "q " + name + " type=" + qtype + " upstream timeout");
                        continue;
                    }
                    len = p.getLength();
                    fwd++;
                    Log.i(T, "q " + name + " type=" + qtype + " forwarded n=" + q);
                }
                out.write(reply(buf, ihl, dns, len));
            }
        } catch (Throwable e) {
            Log.i(T, "loop ended " + e);
        }
    }
}
